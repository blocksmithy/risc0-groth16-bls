package babybear

import (
	"crypto/sha256"
	"math/big"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	fcs "github.com/consensys/gnark/frontend/cs"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/math/emulated/emparams"
)

// Regression guard for gnark GHSA-3mvx-pp85-pm65 as it applies to THIS circuit: gnark's emulated
// small-field mode (the path BabyBear takes inside BLS12-381 Fr) up to v0.16.1/v0.16.2 bounded only
// the UNWEIGHTED SUM of the hinted quotients of its deferred multiplication / zero checks
// (v0.15.0 std/math/emulated/field_smallmul.go:101-118), not each quotient. Two forged quotients
// q = (a·b − r)·p⁻¹ mod N can then cancel in that sum, so a prover satisfies two FALSE statements at
// once. gnark v0.16.2 (smallMulMod) and v0.16.3 (smallCheckZero) range-check every quotient.
//
// The attack replaces gnark's own hints through solver.OverrideHint on the REAL compiled R1CS - what a
// malicious prover can always do - and must be rejected. The hints are located by name; if gnark
// renames them this test fails loudly so the guard is re-pointed rather than silently skipped.
// Both PoCs were confirmed to be ACCEPTED (forgery) on gnark v0.15.0 before the upgrade.

func hintIDBySuffix(t *testing.T, suffix string) solver.HintID {
	t.Helper()
	for _, h := range solver.GetRegisteredHints() {
		if strings.HasSuffix(solver.GetHintName(h), suffix) {
			return solver.GetHintID(h)
		}
	}
	t.Fatalf("gnark hint %q not registered - re-point this soundness guard", suffix)
	return 0
}

// twoFalseEqualities: X1 == Y1 and X2 == Y2 over BabyBear via AssertElemEq (-> smallCheckZero).
type twoFalseEqualities struct{ X1, Y1, X2, Y2 frontend.Variable }

func (c *twoFalseEqualities) Define(api frontend.API) error {
	f, err := NewField(api)
	if err != nil {
		return err
	}
	_, x1 := f.IngestElem(c.X1)
	_, y1 := f.IngestElem(c.Y1)
	_, x2 := f.IngestElem(c.X2)
	_, y2 := f.IngestElem(c.Y2)
	f.AssertElemEq(x1, y1)
	f.AssertElemEq(x2, y2)
	return nil
}

// forgedCheckZero returns q = a·p⁻¹ mod N, which satisfies the native a == q·p for ANY a.
func forgedCheckZero(native *big.Int, in, out []*big.Int) error {
	p, a := in[1], in[2]
	pinv := new(big.Int).ModInverse(p, native)
	out[0].Mod(new(big.Int).Mul(a, pinv), native)
	return nil
}

// twoFalseProducts: A1·B1 == C1 and A2·B2 == C2 through the reducing multiplication (MulMod -> the
// same smallMulMod that emulated.reduce, field_reduce.go mulMod(a, One), runs for every reduction).
type twoFalseProducts struct{ A1, B1, C1, A2, B2, C2 frontend.Variable }

func (c *twoFalseProducts) Define(api frontend.API) error {
	f, err := NewField(api)
	if err != nil {
		return err
	}
	ef, err := emulated.NewField[emparams.BabyBear](api)
	if err != nil {
		return err
	}
	_, a1 := f.IngestElem(c.A1)
	_, b1 := f.IngestElem(c.B1)
	_, c1 := f.IngestElem(c.C1)
	_, a2 := f.IngestElem(c.A2)
	_, b2 := f.IngestElem(c.B2)
	_, c2 := f.IngestElem(c.C2)
	f.AssertElemEq(ef.MulMod(a1, b1), c1)
	f.AssertElemEq(ef.MulMod(a2, b2), c2)
	return nil
}

// forgedMul returns the remainder the prover wants (12 -> 13, 30 -> 29; errors +1/-1 cancel) with
// q = (a·b − r)·p⁻¹ mod N, so every per-entry relation holds mod N.
func forgedMul(native *big.Int, in, out []*big.Int) error {
	p, a, b := in[1], in[2], in[3]
	ab := new(big.Int).Mul(a, b)
	r := new(big.Int).Mod(ab, p)
	switch ab.Int64() {
	case 12:
		r.Add(r, big.NewInt(1))
	case 30:
		r.Sub(r, big.NewInt(1))
	}
	pinv := new(big.Int).ModInverse(p, native)
	q := new(big.Int).Sub(ab, r)
	q.Mul(q, pinv).Mod(q, native)
	out[0].Set(q)
	out[1].Set(r)
	return nil
}

func TestEmulatedRejectsCancellingQuotientForgery(t *testing.T) {
	field := ecc.BLS12_381.ScalarField()
	solve := func(t *testing.T, c frontend.Circuit, assign frontend.Circuit, opts ...solver.Option) error {
		t.Helper()
		ccs, err := frontend.Compile(field, r1cs.NewBuilder, c)
		if err != nil {
			t.Fatal(err)
		}
		w, err := frontend.NewWitness(assign, field)
		if err != nil {
			t.Fatal(err)
		}
		return ccs.IsSolved(w, append([]solver.Option{commitmentStandIn()}, opts...)...)
	}

	t.Run("AssertIsEqual: 5==7 and 7==5", func(t *testing.T) {
		// Positive control: the same circuit and solver options accept TRUE statements, so a rejection
		// below is caused by the constraints, not by the solving setup.
		if err := solve(t, &twoFalseEqualities{}, &twoFalseEqualities{X1: 5, Y1: 5, X2: 7, Y2: 7}); err != nil {
			t.Fatalf("positive control (5==5, 7==7) rejected: %v", err)
		}
		if solve(t, &twoFalseEqualities{}, &twoFalseEqualities{X1: 5, Y1: 7, X2: 7, Y2: 5}) == nil {
			t.Fatal("honest solver accepted false equalities")
		}
		id := hintIDBySuffix(t, "emulated.smallCheckZeroHint")
		if solve(t, &twoFalseEqualities{}, &twoFalseEqualities{X1: 5, Y1: 7, X2: 7, Y2: 5},
			solver.OverrideHint(id, forgedCheckZero)) == nil {
			t.Fatal("UNSOUND: forged zero-check quotients accepted 5==7 and 7==5 (gnark small-field regression)")
		}
	})

	t.Run("Mul: 3*4==13 and 5*6==29", func(t *testing.T) {
		if err := solve(t, &twoFalseProducts{}, &twoFalseProducts{A1: 3, B1: 4, C1: 12, A2: 5, B2: 6, C2: 30}); err != nil {
			t.Fatalf("positive control (3*4==12, 5*6==30) rejected: %v", err)
		}
		if solve(t, &twoFalseProducts{}, &twoFalseProducts{A1: 3, B1: 4, C1: 13, A2: 5, B2: 6, C2: 29}) == nil {
			t.Fatal("honest solver accepted false products")
		}
		id := hintIDBySuffix(t, "emulated.smallMulHint")
		if solve(t, &twoFalseProducts{}, &twoFalseProducts{A1: 3, B1: 4, C1: 13, A2: 5, B2: 6, C2: 29},
			solver.OverrideHint(id, forgedMul)) == nil {
			t.Fatal("UNSOUND: forged multiplication quotients accepted 3*4==13 and 5*6==29 (gnark small-field regression)")
		}
	})
}

// commitmentStandIn replaces gnark's bsb22 commitment placeholder for R1CS solving in tests. In a real
// proof the Groth16 prover computes the value (Pedersen commitment of the committed wires, hashed to
// Fr) and the verifier recomputes it; without a proving key, gnark's placeholder returns crypto/rand
// output under `go test` (frontend/cs/commitment.go), which would make these tests nondeterministic.
// The stand-in plays the same Fiat-Shamir role deterministically: SHA-256 of the committed values,
// reduced mod r.
func commitmentStandIn() solver.Option {
	return solver.OverrideHint(solver.GetHintID(fcs.Bsb22CommitmentComputePlaceholder),
		func(mod *big.Int, in, out []*big.Int) error {
			h := sha256.New()
			for _, x := range in {
				b := x.Bytes()
				h.Write([]byte{byte(len(b))})
				h.Write(b)
			}
			out[0].SetBytes(h.Sum(nil))
			out[0].Mod(out[0], mod)
			return nil
		})
}
