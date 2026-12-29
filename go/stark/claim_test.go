package stark

import (
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
)

// risc0ClaimDigest is RISC0's authoritative SHA-256 claim digest for the committed identity_bls
// seal (the ReceiptClaim digest of the proven receipt), as printed by the fork's
// dump_identity_bls_fixture ("FIXTURE KAT", risc0 v3.2.0, branch
// fixture-dump-3.2.0 @ 06ebab74a62b2b460b51b4a6d7d726755dfc6b4f) in the same run that
// wrote seal.bin. Hardcoded as a self-contained KAT so this test depends on no external file.
// That branch is the fork commit 880a2609aaa2bf222ddf08cdb411be68c5821ed9 plus the dump code only.
// (v3.1.0 seal: c6fa1f400c3a610f31cefbad06493e283ff6c1b50fc6fb9d526be2bc70e94e7f.)
const risc0ClaimDigest = "f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f7"

// TestBindClaimMatchesRisc0Claim is the NON-CIRCULAR anchor for the claim binding: it reconstructs
// the SHA-256 claim digest from the seal globals (via read_sha_halfs' byte layout) and asserts it
// equals RISC0's authoritative value - pinning BindClaim's globals->claim_digest decoding to RISC0's
// actual claim, without recomputing it from the verifier code.
func TestBindClaimMatchesRisc0Claim(t *testing.T) {
	seal := readSeal(t)
	if len(seal) != 55667 {
		t.Skipf("seal.bin is %d words", len(seal))
	}
	p, err := ParsePrefix(seal)
	if err != nil {
		t.Fatal(err)
	}
	// read_sha_halfs byte layout: each half h -> bytes (h & 0xff), (h >> 8).
	var digest [32]byte
	for i := 0; i < 16; i++ {
		h := p.Globals[16+i].(*big.Int).Uint64()
		digest[2*i] = byte(h & 0xff)
		digest[2*i+1] = byte(h >> 8)
	}
	got := ""
	for _, b := range digest {
		got += hexByte(b)
	}
	if got != risc0ClaimDigest {
		t.Fatalf("reconstructed claim digest %s != RISC0 claim_digest %s", got, risc0ClaimDigest)
	}
}

func hexByte(b byte) string {
	const hx = "0123456789abcdef"
	return string([]byte{hx[b>>4], hx[b&0xf]})
}

// TestVerifyReceiptRejectsWrongPublic is the negative suite for the 5 public inputs (risc0 schema):
// each must be bound to the seal, so a wrong value for any of control_root / claim_digest /
// control_id must be rejected - a prover cannot prove an arbitrary statement, program, or platform
// against this seal.
func TestVerifyReceiptRejectsWrongPublic(t *testing.T) {
	bump := func(v frontend.Variable) frontend.Variable {
		return new(big.Int).Add(v.(*big.Int), big.NewInt(1))
	}
	cases := []struct {
		name   string
		mutate func(*ReceiptCircuit)
	}{
		{"control_root_low", func(c *ReceiptCircuit) { c.ControlRootLow = bump(c.ControlRootLow) }},
		{"control_root_high", func(c *ReceiptCircuit) { c.ControlRootHigh = bump(c.ControlRootHigh) }},
		{"claim_digest_low", func(c *ReceiptCircuit) { c.ClaimDigestLow = bump(c.ClaimDigestLow) }},
		{"claim_digest_high", func(c *ReceiptCircuit) { c.ClaimDigestHigh = bump(c.ClaimDigestHigh) }},
		{"control_id", func(c *ReceiptCircuit) { c.ControlID = bump(c.ControlID) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const nq = 1
			c := loadReceipt(t, nq)
			tc.mutate(c)
			if err := test.IsSolved(ReceiptTemplate(nq), c, ecc.BLS12_381.ScalarField()); err == nil {
				t.Fatalf("expected a wrong %s public input to be rejected", tc.name)
			}
		})
	}
}

// Values from RISC0's side (risc0 v3.2.0 recursion/src/control_id.rs, identical at the BLS fork
// tag v3.2.0-bls.1): what a verifier compares public inputs [0], [1] and [4] with.
const (
	risc0AllowedControlRoot   = "361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775"
	risc0BlsIdentityControlID = "b182a24d3d021653422be786870772450d060df2b675058b20e126da17144350"
)

// TestReceiptPublicsMatchPlatform derives the control root and the program control_id from the
// committed seal outside the circuit and compares them with RISC0's hex constants and with the
// values the verifier uses (ControlRootSplit, ControlIDFr):
//
//   - control root: the even-indexed globals[0,2,…,14] from ParsePrefix, as 8 little-endian u32
//     words, are the 32 bytes of ALLOWED_CONTROL_ROOT;
//   - control_id: the Merkle root of the CODE group's top row, folded natively with a poseidon_bls
//     permutation written from the round constants and the dense matrix in consts.go (the same
//     definition as denseRounds in the poseidon_bls tests), is BLS_IDENTITY_CONTROL_ID read as a
//     little-endian Fr.
//
// The circuit binds these seal values to public inputs [0], [1], [4] (TestVerifyReceiptReal,
// TestVerifyReceiptRejectsWrongPublic); this test shows that for the committed seal they are the
// platform values a verifier pins.
func TestReceiptPublicsMatchPlatform(t *testing.T) {
	seal := readSeal(t)
	p, err := ParsePrefix(seal)
	if err != nil {
		t.Fatal(err)
	}

	var root [32]byte
	for k := 0; k < 8; k++ {
		binary.LittleEndian.PutUint32(root[4*k:], uint32(p.Globals[2*k].(*big.Int).Uint64()))
	}
	if got := hex.EncodeToString(root[:]); got != risc0AllowedControlRoot {
		t.Fatalf("seal control root %s != ALLOWED_CONTROL_ROOT %s", got, risc0AllowedControlRoot)
	}
	le := func(b []byte) *big.Int {
		be := slices.Clone(b)
		slices.Reverse(be)
		return new(big.Int).SetBytes(be)
	}
	crLow, crHigh := ControlRootSplit()
	if le(root[:16]).Cmp(crLow) != 0 || le(root[16:]).Cmp(crHigh) != 0 {
		t.Fatal("ControlRootSplit is not the split of the seal's control root")
	}

	codeRoot := nativeMerkleRoot(t, p.CodeTop)
	id, _ := hex.DecodeString(risc0BlsIdentityControlID)
	if codeRoot.Cmp(le(id)) != 0 {
		t.Fatalf("seal code root %s != BLS_IDENTITY_CONTROL_ID as Fr %s", codeRoot, le(id))
	}
	if codeRoot.Cmp(ControlIDFr()) != 0 {
		t.Fatal("ControlIDFr is not the seal's code root")
	}
}

// nativeMerkleRoot folds a top row of digests with hash_pair(a, b) = permute(0, a, b)[0], outside
// the circuit, the way risc0 verify/merkle.rs does.
func nativeMerkleRoot(t *testing.T, top []frontend.Variable) *big.Int {
	t.Helper()
	perm := nativePoseidon(t)
	level := make([]*big.Int, len(top))
	for i, v := range top {
		level[i] = v.(*big.Int)
	}
	for len(level) > 1 {
		next := make([]*big.Int, len(level)/2)
		for i := range next {
			next[i] = perm([3]*big.Int{new(big.Int), level[2*i], level[2*i+1]})[0]
		}
		level = next
	}
	return level[0]
}

// nativePoseidon returns the poseidon_bls permutation over plain integers mod r, as Poseidon
// defines it: each round adds its constants, applies x^5 to every cell (full round) or to cell 0
// (partial round), and multiplies by the dense matrix. The constants are read from the source of
// go/hash/poseidon_bls/consts.go, so the in-circuit gadget is not used.
func nativePoseidon(t *testing.T) func([3]*big.Int) [3]*big.Int {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "hash", "poseidon_bls", "consts.go"))
	if err != nil {
		t.Fatal(err)
	}
	block := func(name string) []*big.Int {
		m := regexp.MustCompile(`(?s)var ` + name + ` = \[\]string\{(.*?)\n\}`).FindSubmatch(src)
		if m == nil {
			t.Fatalf("%s not found in consts.go", name)
		}
		var out []*big.Int
		for _, d := range regexp.MustCompile(`"(\d+)"`).FindAllSubmatch(m[1], -1) {
			v, _ := new(big.Int).SetString(string(d[1]), 10)
			out = append(out, v)
		}
		return out
	}
	const cells, halfFull, partial = 3, 4, 57
	rc, mds := block("roundConstantsDec"), block("mdsDec")
	if len(rc) != (2*halfFull+partial)*cells || len(mds) != cells*cells {
		t.Fatalf("consts.go holds %d round constants and %d matrix entries", len(rc), len(mds))
	}
	r := ecc.BLS12_381.ScalarField()
	return func(in [3]*big.Int) [3]*big.Int {
		s := in
		for round := 0; round < 2*halfFull+partial; round++ {
			isPartial := round >= halfFull && round < halfFull+partial
			for i := range s {
				s[i] = new(big.Int).Add(s[i], rc[round*cells+i])
				if i == 0 || !isPartial {
					s[i].Exp(s[i], big.NewInt(5), r)
				}
			}
			var next [3]*big.Int
			for i := range next {
				next[i] = new(big.Int)
				for j := range s {
					next[i].Add(next[i], new(big.Int).Mul(mds[i*cells+j], s[j]))
				}
				next[i].Mod(next[i], r)
			}
			s = next
		}
		return s
	}
}
