package stark

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
)

// Claim/control binding constants. Source: risc0 v3.2.0 (upstream 31f6d18c3aac6032f2d1730f9886af3c2724ad6d;
// BLS fork commit 880a2609aaa2bf222ddf08cdb411be68c5821ed9; the fork tag v3.2.0-bls.1, commit
// 4bd99aefa17cae1fa5e3a099123a2f7e11ecfca8, leaves control_id.rs unchanged). These are the values a
// verifier compares public inputs [0], [1] and [4] with; the circuit does not contain them.
//
//   - controlRootWords: the 8 little-endian u32 words of ALLOWED_CONTROL_ROOT
//     (recursion/src/control_id.rs: 361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775,
//     identical in upstream v3.2.0 and the fork), which is the inner poseidon2 control root. The
//     succinct receipt's seal encodes this in the even-indexed slots of globals[0:16]
//     (succinct.rs:179-185); each word is a canonical BabyBear element. Checked by
//     `make verify-constants`. (v3.1.0: e6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d.)
//   - blsIdentityControlIDFr: BLS_IDENTITY_CONTROL_ID
//     (b182a24d3d021653422be786870772450d060df2b675058b20e126da17144350, fork `cargo xtask bootstrap`)
//     interpreted as a poseidon_bls digest Fr value (digest_to_fr = little-endian bytes -> Fr) - the
//     control_id of the identity_bls program. The seal's CODE-group Merkle root (the program
//     control_id, succinct.rs check_code) is public input [4], which a verifier compares with it.
//     (v3.1.0: acb4279b0e36f4c80040b8f019ebf13b751b6afeede44e5d320dbd3811e8070d.)
var (
	controlRootWords = []*big.Int{
		big.NewInt(1537089078), big.NewInt(944753016), big.NewInt(1371268540), big.NewInt(1187039412),
		big.NewInt(1798233674), big.NewInt(189814554), big.NewInt(883120056), big.NewInt(1977077827),
	}
	blsIdentityControlIDFr, _ = new(big.Int).SetString(
		"36303545317981245618064502712970185857260736675915881101706522927840996000433", 10)
)

// BindClaim ties the verified seal output (globals) and program identity to the circuit's public
// inputs, mirroring risc0 succinct.rs verify_integrity_with_context (the control-root/control-id
// checks + the read_sha_halfs claim extraction). It assumes the globals have already been ingested
// (canonical) and the seal Merkle/FRI-verified, so the globals are reliable.
//
// The circuit binds each value to a public input and does not compare it with a constant. The
// checks risc0 makes against its constants are made by the verifier of the proof, which compares
// the public inputs with them:
//
//   - inner control root: the even-indexed globals[0,2,…,14] are public inputs [0], [1]; the
//     verifier compares them with ALLOWED_CONTROL_ROOT, which shows that the receipt was produced
//     by the standard recursion circuit (succinct.rs:179-196);
//   - program control_id: the CODE-group root (= the program's control_id) is public input [4];
//     the verifier compares it with BLS_IDENTITY_CONTROL_ID, which shows that the seal is an
//     identity_bls re-proof (succinct.rs check_code; with the single allowed program fixed by the
//     verifier, the control-inclusion proof to the outer root is not needed);
//   - claim digest: globals[16:32] are 16 SHA half-words (each range-checked < 2^16, mirroring
//     RISC0 read_sha_halfs' `(half>>8) as u8`); they reconstruct the 8-word claim digest, packed
//     into the two public-input scalars claimLo/claimHi (low/high 128 bits, < 2^128 by the half
//     range checks). See PUBLIC_INPUTS.md.
//
// The five public inputs match risc0's Groth16 receipt schema exactly (just over BLS12-381 instead
// of BN254). SOURCE OF TRUTH: risc0-groth16 `src/verifier.rs::Verifier::new` builds
// `&[a0, a1, c0, c1, id_bn254_fr]` and `split_digest` - risc0 v3.0.4. Order:
//
//	[0] control_root_low   [1] control_root_high   (the inner poseidon2 recursion control root)
//	[2] claim_digest_low   [3] claim_digest_high   (the ReceiptClaim digest - guest + journal)
//	[4] control_id                                  (the recursion program's control_id = code root)
//
// risc0 `split_digest` reverses the 32-byte digest image to big-endian and returns (low=be[16:32],
// high=be[0:16]); for an 8-u32-word digest that equals packing words[0..4] (low) and words[4..8]
// (high) little-endian, verified against the source. control_id = `from_be(reverse(as_bytes))` =
// `from_le(as_bytes)` = digest_to_fr.
//
// The verifier of a proof under this circuit's key fixes inputs [0], [1] and [4] to
// ControlRootSplit and ControlIDFr and computes inputs [2], [3] from the claim it expects
// (ReceiptClaim::ok(image_id, journal) for a successful run); without that, a valid proof does
// not show which receipt it is about. The key does not
// serve other risc0 versions: the circuit embeds the v3.2.0 recursion tables (taps, poly_ext), so a
// version with other tables needs a new circuit and a new key.
func BindClaim(api frontend.API, globals []frontend.Variable,
	codeRoot, controlRootLow, controlRootHigh, claimDigestLow, claimDigestHigh, controlID frontend.Variable) {

	// pack 4 little-endian 32-bit words into a 128-bit value (word[k]·2^(32k)); < 2^128, no Fr wrap.
	pack := func(ws []frontend.Variable) frontend.Variable {
		acc := frontend.Variable(0)
		shift := big.NewInt(1)
		for _, w := range ws {
			acc = api.Add(acc, api.Mul(w, shift))
			shift = new(big.Int).Lsh(shift, 32)
		}
		return acc
	}

	// Inner control root = the 8 even-indexed words of globals[0:16] (poseidon2 digest words, each a
	// canonical BabyBear elem < p < 2^32). Bind its split to public inputs [0],[1].
	cr := []frontend.Variable{globals[0], globals[2], globals[4], globals[6],
		globals[8], globals[10], globals[12], globals[14]}
	api.AssertIsEqual(pack(cr[0:4]), controlRootLow)
	api.AssertIsEqual(pack(cr[4:8]), controlRootHigh)

	// Claim digest from globals[16:32] = 16 SHA half-words. word[j] = half[2j] + half[2j+1]·2^16,
	// each half range-checked < 2^16 (read_sha_halfs rejects halves that don't fit in 16 bits).
	// Bind its split to public inputs [2],[3].
	two16 := big.NewInt(1 << 16)
	cd := make([]frontend.Variable, 8)
	for j := 0; j < 8; j++ {
		lo := globals[16+2*j]
		hi := globals[16+2*j+1]
		api.ToBinary(lo, 16) // < 2^16
		api.ToBinary(hi, 16) // < 2^16
		cd[j] = api.Add(lo, api.Mul(hi, two16))
	}
	api.AssertIsEqual(pack(cd[0:4]), claimDigestLow)
	api.AssertIsEqual(pack(cd[4:8]), claimDigestHigh)

	// Program control_id = the CODE-group Merkle root. Bind to public input [4]. The circuit does not
	// contain BLS_IDENTITY_CONTROL_ID: the verifier compares this input with it.
	api.AssertIsEqual(codeRoot, controlID)
}

// claimDigestFromGlobals reconstructs the (lo, hi) claim-digest public scalars from the parsed seal
// globals - witness preparation (off-circuit, over concrete *big.Int values), matching BindClaim's
// in-circuit reconstruction: word[j] = half[2j] + half[2j+1]·2^16 over globals[16:32], then
// lo = words[0..4], hi = words[4..8] packed little-endian.
func claimDigestFromGlobals(globals []frontend.Variable) (lo, hi *big.Int) {
	g := func(i int) *big.Int { return globals[i].(*big.Int) }
	words := make([]*big.Int, 8)
	for j := 0; j < 8; j++ {
		words[j] = new(big.Int).Add(g(16+2*j), new(big.Int).Lsh(g(16+2*j+1), 16))
	}
	lo, hi = new(big.Int), new(big.Int)
	for k := 0; k < 4; k++ {
		lo.Add(lo, new(big.Int).Lsh(words[k], uint(32*k)))
		hi.Add(hi, new(big.Int).Lsh(words[4+k], uint(32*k)))
	}
	return
}

// ControlRootSplit returns the (low, high) 128-bit halves of ALLOWED_CONTROL_ROOT in risc0
// split_digest order - the EXPECTED values of public inputs [0],[1]. The on-chain verifier checks
// the proof's control_root inputs against these platform constants.
func ControlRootSplit() (low, high *big.Int) {
	lo, hi := new(big.Int), new(big.Int)
	for k := 0; k < 4; k++ {
		lo.Add(lo, new(big.Int).Lsh(controlRootWords[k], uint(32*k)))
		hi.Add(hi, new(big.Int).Lsh(controlRootWords[4+k], uint(32*k)))
	}
	return lo, hi
}

// ControlIDFr returns BLS_IDENTITY_CONTROL_ID as the Fr public input [4] - the expected program
// control_id the on-chain verifier checks the proof's control_id input against.
func ControlIDFr() *big.Int { return new(big.Int).Set(blsIdentityControlIDFr) }
