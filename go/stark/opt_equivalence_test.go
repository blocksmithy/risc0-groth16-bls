package stark

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/test"

	bb "github.com/pitcon/stark-to-snark-bls/go/field/babybear"
)

// Differential equivalence of the reordered arithmetic against the ORIGINAL implementations (kept
// below verbatim as references):
//
//	O1 E4Mul with NBETA as the constant -11      vs  NBETA as the 31-bit p-11
//	O2 EvalU sharing c_j·z^j per register        vs  per-back x = z·k, then power-sum poly_eval
//	O3 PolyEval by Horner                        vs  explicit powers (RISC0's poly_eval order)
//	O4 PolyEvalBase at a base-field point        vs  PolyEval at the lifted point (x, 0, 0, 0)
//
// Both forms are computed in ONE circuit on seeded random inputs and asserted equal; the gnark test
// engine solves with honest hints, so a failure means the two code paths compute different field
// values. Two distinct polynomial expressions of degree d agree at a uniformly random point with
// probability <= d/p (p ~ 2^31, d <= 64), so each trial misses a wrong rewrite with probability
// <= ~2^-25. The algebraic identities themselves are proven in the comments at each function and in
// SOUNDNESS.md; this test checks that the CODE implements them.

// refE4MulP11 is the original E4Mul: NBETA = p - 11 as a 31-bit MulConst.
func refE4MulP11(f *emulated.Field[bb.Base], a, b bb.E4) bb.E4 {
	nbeta := new(big.Int).Sub(bb.Base{}.Modulus(), big.NewInt(bb.Beta))
	m := func(x, y *bb.Elem) *bb.Elem { return f.Mul(x, y) }
	add := func(xs ...*bb.Elem) *bb.Elem {
		acc := xs[0]
		for _, x := range xs[1:] {
			acc = f.Add(acc, x)
		}
		return acc
	}
	nb := func(x *bb.Elem) *bb.Elem { return f.MulConst(x, nbeta) }
	a0, a1, a2, a3 := a.C[0], a.C[1], a.C[2], a.C[3]
	b0, b1, b2, b3 := b.C[0], b.C[1], b.C[2], b.C[3]
	return bb.E4{C: [4]*bb.Elem{
		add(m(a0, b0), nb(add(m(a1, b3), m(a2, b2), m(a3, b1)))),
		add(m(a0, b1), m(a1, b0), nb(add(m(a2, b3), m(a3, b2)))),
		add(m(a0, b2), m(a1, b1), m(a2, b0), nb(m(a3, b3))),
		add(m(a0, b3), m(a1, b2), m(a2, b1), m(a3, b0)),
	}}
}

// refPolyEvalPowerSum is the original PolyEval (explicit powers, RISC0's poly_eval order).
func refPolyEvalPowerSum(f *bb.Field, coeffs []bb.E4, x bb.E4) bb.E4 {
	mulX := f.E4One()
	tot := f.E4Zero()
	for _, c := range coeffs {
		tot = f.E4Add(tot, f.E4Mul(c, mulX))
		mulX = f.E4Mul(mulX, x)
	}
	return tot
}

// refEvalUPerBack is the original EvalU (per back: x = z·back_one^back, then poly_eval).
func refEvalUPerBack(f *bb.Field, coeffU []bb.E4, z bb.E4) []bb.E4 {
	evalU := make([]bb.E4, 0, tapsTable.TapSize)
	curPos := 0
	for _, r := range tapsTable.Regs {
		coeffs := coeffU[curPos : curPos+r.Size]
		for i := 0; i < r.Size; i++ {
			k := new(big.Int).Exp(friBackOne, big.NewInt(int64(r.Backs[i])), friP)
			evalU = append(evalU, refPolyEvalPowerSum(f, coeffs, f.E4ScalarMulConst(z, k)))
		}
		curPos += r.Size
	}
	return evalU
}

type optEquivCircuit struct {
	A, B   [4]frontend.Variable
	Coeffs [64][4]frontend.Variable
	X      [4]frontend.Variable
	XBase  frontend.Variable
	CoeffU [659][4]frontend.Variable
	Z      [4]frontend.Variable
}

func (c *optEquivCircuit) Define(api frontend.API) error {
	f, err := bb.NewField(api)
	if err != nil {
		return err
	}
	ef, err := emulated.NewField[bb.Base](api)
	if err != nil {
		return err
	}
	ing := func(v [4]frontend.Variable) bb.E4 {
		var e bb.E4
		for i := 0; i < 4; i++ {
			_, e.C[i] = f.IngestElem(v[i])
		}
		return e
	}
	a, b, x, z := ing(c.A), ing(c.B), ing(c.X), ing(c.Z)
	_, xb := f.IngestElem(c.XBase)
	coeffs := make([]bb.E4, len(c.Coeffs))
	for i := range coeffs {
		coeffs[i] = ing(c.Coeffs[i])
	}
	coeffU := make([]bb.E4, len(c.CoeffU))
	for i := range coeffU {
		coeffU[i] = ing(c.CoeffU[i])
	}

	f.E4AssertEq(f.E4Mul(a, b), refE4MulP11(ef, a, b))                               // O1
	f.E4AssertEq(PolyEval(f, coeffs[:16], x), refPolyEvalPowerSum(f, coeffs[:16], x)) // O3, FRI fold size
	f.E4AssertEq(PolyEval(f, coeffs, x), refPolyEvalPowerSum(f, coeffs, x))           // O3, final-layer size
	xLift := f.E4From(xb, f.Const(0), f.Const(0), f.Const(0))
	f.E4AssertEq(PolyEvalBase(f, coeffs, xb), refPolyEvalPowerSum(f, coeffs, xLift)) // O4
	got, want := EvalU(f, coeffU, z), refEvalUPerBack(f, coeffU, z)                  // O2, all 643 taps
	for i := range got {
		f.E4AssertEq(got[i], want[i])
	}
	return nil
}

func TestOptimizedArithmeticMatchesOriginal(t *testing.T) {
	rng := rand.New(rand.NewSource(20261130))
	p := babyBearP.Int64()
	r := func() frontend.Variable { return rng.Int63n(p) }
	r4 := func() [4]frontend.Variable { return [4]frontend.Variable{r(), r(), r(), r()} }
	for trial := 0; trial < 4; trial++ {
		w := &optEquivCircuit{A: r4(), B: r4(), X: r4(), XBase: r(), Z: r4()}
		for i := range w.Coeffs {
			w.Coeffs[i] = r4()
		}
		for i := range w.CoeffU {
			w.CoeffU[i] = r4()
		}
		if err := test.IsSolved(&optEquivCircuit{}, w, ecc.BLS12_381.ScalarField()); err != nil {
			t.Fatalf("trial %d: reordered arithmetic differs from the original: %v", trial, err)
		}
	}
}
