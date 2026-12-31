package stark

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"

	bb "github.com/blocksmithy/risc0-groth16-bls/go/field/babybear"
)

// Limb-rebinding negatives for the claim/control public-input binding - the attack shapes of
// risc0 GHSA-g6qg-9j8p-7j87 part (a) / zirgen GHSA-qvmf-qrrq-p2w4 ("non-canonical IOP limb
// rebinding"). The fixed circom wrapper (zirgen circom.cpp, commits 87fef23 + 5adc700) constrains the
// 32 output limbs before packing: limbs 16..31 to 16 bits, even limbs 0..14 to canonical BabyBear,
// odd limbs 1..15 to zero. Here the same guarantees come from:
//   - IngestElem on every global (driver.go VerifyValidity) - canonical < p;
//   - BindClaim's 16-bit checks on the claim half-words (claim.go);
//   - BindClaim packing only the even control-root limbs (padding never reaches a public input,
//     exactly as RISC0 succinct.rs filters i&1 == 0 without checking the padding).
//
// limbBind reproduces the production wiring for the globals: IngestElem on all 33, then BindClaim on
// the SAME wires (driver.go:73 + :202). The ablation circuits each drop one guard to prove that the
// corresponding rejection is caused by that guard (the negatives are not vacuous).
type limbBind struct {
	Globals                       [33]frontend.Variable
	CodeRoot                      frontend.Variable
	CRLo, CRHi, CDLo, CDHi, CtlID frontend.Variable `gnark:",public"`
}

func (c *limbBind) Define(api frontend.API) error {
	f, err := bb.NewField(api)
	if err != nil {
		return err
	}
	for i := range c.Globals {
		f.IngestElem(c.Globals[i])
	}
	BindClaim(api, c.Globals[:], c.CodeRoot, c.CRLo, c.CRHi, c.CDLo, c.CDHi, c.CtlID)
	return nil
}

// limbBindNoIngest: ablation - BindClaim without IngestElem on the globals.
type limbBindNoIngest struct {
	Globals                       [33]frontend.Variable
	CodeRoot                      frontend.Variable
	CRLo, CRHi, CDLo, CDHi, CtlID frontend.Variable `gnark:",public"`
}

func (c *limbBindNoIngest) Define(api frontend.API) error {
	BindClaim(api, c.Globals[:], c.CodeRoot, c.CRLo, c.CRHi, c.CDLo, c.CDHi, c.CtlID)
	return nil
}

// limbBindNoHalfRange: ablation - IngestElem + BindClaim's claim packing WITHOUT its 16-bit checks.
type limbBindNoHalfRange struct {
	Globals    [33]frontend.Variable
	CDLo, CDHi frontend.Variable `gnark:",public"`
}

func (c *limbBindNoHalfRange) Define(api frontend.API) error {
	f, err := bb.NewField(api)
	if err != nil {
		return err
	}
	for i := range c.Globals {
		f.IngestElem(c.Globals[i])
	}
	two16 := big.NewInt(1 << 16)
	cd := make([]frontend.Variable, 8)
	for j := 0; j < 8; j++ {
		cd[j] = api.Add(c.Globals[16+2*j], api.Mul(c.Globals[16+2*j+1], two16))
	}
	pack := func(ws []frontend.Variable) frontend.Variable {
		acc := frontend.Variable(0)
		shift := big.NewInt(1)
		for _, w := range ws {
			acc = api.Add(acc, api.Mul(w, shift))
			shift = new(big.Int).Lsh(shift, 32)
		}
		return acc
	}
	api.AssertIsEqual(pack(cd[0:4]), c.CDLo)
	api.AssertIsEqual(pack(cd[4:8]), c.CDHi)
	return nil
}

// packLimbs packs 33 limbs exactly as BindClaim does - what an attacker publishes for mutated limbs.
func packLimbs(g [33]*big.Int) (crLo, crHi, cdLo, cdHi *big.Int) {
	crLo, crHi, cdLo, cdHi = new(big.Int), new(big.Int), new(big.Int), new(big.Int)
	for k := 0; k < 4; k++ {
		crLo.Add(crLo, new(big.Int).Lsh(g[2*k], uint(32*k)))
		crHi.Add(crHi, new(big.Int).Lsh(g[8+2*k], uint(32*k)))
	}
	word := func(j int) *big.Int { return new(big.Int).Add(g[16+2*j], new(big.Int).Lsh(g[17+2*j], 16)) }
	for k := 0; k < 4; k++ {
		cdLo.Add(cdLo, new(big.Int).Lsh(word(k), uint(32*k)))
		cdHi.Add(cdHi, new(big.Int).Lsh(word(4+k), uint(32*k)))
	}
	return
}

func TestBindClaimRejectsLimbRebinding(t *testing.T) {
	seal := readSeal(t)
	if len(seal) != sealWordsPo2_18 {
		t.Skipf("seal.bin is %d words", len(seal))
	}
	p, err := ParsePrefix(seal)
	if err != nil {
		t.Fatal(err)
	}
	var g [33]*big.Int
	for i := range g {
		g[i] = new(big.Int).Set(p.Globals[i].(*big.Int))
	}
	clone := func() [33]*big.Int {
		var o [33]*big.Int
		for i := range g {
			o[i] = new(big.Int).Set(g[i])
		}
		return o
	}
	field := ecc.BLS12_381.ScalarField()
	full := func(l [33]*big.Int, crLo, crHi, cdLo, cdHi *big.Int) error {
		a := &limbBind{CodeRoot: ControlIDFr(), CtlID: ControlIDFr(), CRLo: crLo, CRHi: crHi, CDLo: cdLo, CDHi: cdHi}
		for i := range l {
			a.Globals[i] = l[i]
		}
		return test.IsSolved(&limbBind{}, a, field)
	}
	noIngest := func(l [33]*big.Int, crLo, crHi, cdLo, cdHi *big.Int) error {
		a := &limbBindNoIngest{CodeRoot: ControlIDFr(), CtlID: ControlIDFr(), CRLo: crLo, CRHi: crHi, CDLo: cdLo, CDHi: cdHi}
		for i := range l {
			a.Globals[i] = l[i]
		}
		return test.IsSolved(&limbBindNoIngest{}, a, field)
	}
	noHalf := func(l [33]*big.Int, cdLo, cdHi *big.Int) error {
		a := &limbBindNoHalfRange{CDLo: cdLo, CDHi: cdHi}
		for i := range l {
			a.Globals[i] = l[i]
		}
		return test.IsSolved(&limbBindNoHalfRange{}, a, field)
	}

	// Anchors: the real limbs pack to RISC0's claim digest (risc0ClaimDigest, claim_test.go) and to
	// the platform ALLOWED_CONTROL_ROOT split; the honest assignment is accepted.
	crLo, crHi, cdLo, cdHi := packLimbs(g)
	wantLo, wantHi := claimDigestSplitHex(t, risc0ClaimDigest)
	if cdLo.Cmp(wantLo) != 0 || cdHi.Cmp(wantHi) != 0 {
		t.Fatal("anchor: seal claim limbs do not pack to RISC0's claim digest")
	}
	if pl, ph := ControlRootSplit(); crLo.Cmp(pl) != 0 || crHi.Cmp(ph) != 0 {
		t.Fatal("anchor: seal control-root limbs do not pack to ALLOWED_CONTROL_ROOT")
	}
	if err := full(g, crLo, crHi, cdLo, cdHi); err != nil {
		t.Fatalf("honest limbs rejected: %v", err)
	}

	t.Run("half-word aliasing, same public digest", func(t *testing.T) {
		// Move 2^16 from one claim word's high half into its low half: both limbs stay canonical and
		// the packed public digest is unchanged - only the 16-bit checks can reject it.
		j := -1
		for k := 0; k < 8; k++ {
			if g[17+2*k].Sign() > 0 {
				j = k
				break
			}
		}
		if j < 0 {
			t.Fatal("no nonzero high half to alias")
		}
		m := clone()
		m[16+2*j].Add(m[16+2*j], big.NewInt(1<<16))
		m[17+2*j].Sub(m[17+2*j], big.NewInt(1))
		if _, _, l, h := packLimbs(m); l.Cmp(cdLo) != 0 || h.Cmp(cdHi) != 0 {
			t.Fatal("setup: aliasing changed the packed digest")
		}
		if full(m, crLo, crHi, cdLo, cdHi) == nil {
			t.Fatal("aliased half-words accepted")
		}
		if noHalf(m, cdLo, cdHi) != nil {
			t.Fatal("ablation: still rejected without the 16-bit checks - rejection not attributable")
		}
	})

	t.Run("non-canonical claim limb v+p, forged matching digest", func(t *testing.T) {
		m := clone()
		m[16].Add(m[16], babyBearP)
		_, _, l, h := packLimbs(m)
		if full(m, crLo, crHi, l, h) == nil {
			t.Fatal("claim limb v+p accepted")
		}
	})

	t.Run("non-canonical control-root limb v+p, forged matching root", func(t *testing.T) {
		m := clone()
		m[0].Add(m[0], babyBearP)
		l, h, _, _ := packLimbs(m)
		if full(m, l, h, cdLo, cdHi) == nil {
			t.Fatal("control-root limb v+p accepted")
		}
		if noIngest(m, l, h, cdLo, cdHi) != nil {
			t.Fatal("ablation: still rejected without IngestElem - rejection not attributable")
		}
	})

	t.Run("padding limb never reaches a public input", func(t *testing.T) {
		// RISC0 succinct.rs ignores the odd control-root limbs without checking them; so does the
		// circuit. A nonzero padding limb must leave all five public inputs unchanged.
		m := clone()
		m[1] = big.NewInt(12345)
		if l, h, dl, dh := packLimbs(m); l.Cmp(crLo) != 0 || h.Cmp(crHi) != 0 || dl.Cmp(cdLo) != 0 || dh.Cmp(cdHi) != 0 {
			t.Fatal("a padding limb changed a public input")
		}
		if err := full(m, crLo, crHi, cdLo, cdHi); err != nil {
			t.Fatalf("padding limb rejected (RISC0 accepts any padding): %v", err)
		}
	})
}

// claimDigestSplitHex derives (lo, hi) public scalars from a RISC0 claim-digest hex string
// independently of BindClaim: lo = little-endian int of bytes[0:16], hi = bytes[16:32]
// (risc0-groth16 split_digest, see claim.go).
func claimDigestSplitHex(t *testing.T, hx string) (lo, hi *big.Int) {
	t.Helper()
	b, err := hex.DecodeString(hx)
	if err != nil || len(b) != 32 {
		t.Fatalf("bad digest hex %q", hx)
	}
	le := func(x []byte) *big.Int {
		r := make([]byte, len(x))
		for i := range x {
			r[len(x)-1-i] = x[i]
		}
		return new(big.Int).SetBytes(r)
	}
	return le(b[0:16]), le(b[16:32])
}
