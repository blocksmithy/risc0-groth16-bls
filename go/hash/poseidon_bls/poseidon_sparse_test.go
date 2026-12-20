package poseidon_bls

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/test"
)

// denseRounds is the permutation as Poseidon defines it and risc0 computes it: in every round add the
// round constants, apply x^5 to all cells (full round) or to cell 0 (partial round), multiply by the
// dense matrix. Plain integers mod r, straight from consts.go, without the sparse rewriting.
func denseRounds(in [Cells]*big.Int) [Cells]*big.Int {
	r := ecc.BLS12_381.ScalarField()
	dec := func(s string) *big.Int { v, _ := new(big.Int).SetString(s, 10); return v }
	s := in
	for round := 0; round < 2*RoundsHalfFull+RoundsPartial; round++ {
		partial := round >= RoundsHalfFull && round < RoundsHalfFull+RoundsPartial
		for i := range s {
			s[i] = new(big.Int).Add(s[i], dec(roundConstantsDec[round*Cells+i]))
			if i == 0 || !partial {
				s[i].Exp(s[i], big.NewInt(5), r)
			}
		}
		var t [Cells]*big.Int
		for i := range t {
			t[i] = new(big.Int)
			for j := range s {
				t[i].Add(t[i], new(big.Int).Mul(dec(mdsDec[i*Cells+j]), s[j]))
			}
			t[i].Mod(t[i], r)
		}
		s = t
	}
	return s
}

func TestPermuteMatchesOriginalRounds(t *testing.T) {
	r := ecc.BLS12_381.ScalarField()
	rng := rand.New(rand.NewSource(20261217))
	last := new(big.Int).Sub(r, big.NewInt(1))
	inputs := [][Cells]*big.Int{
		{big.NewInt(0), big.NewInt(0), big.NewInt(0)},
		{big.NewInt(0), big.NewInt(1), big.NewInt(2)},
		{last, last, last},
	}
	for i := 0; i < 40; i++ {
		inputs = append(inputs, [Cells]*big.Int{new(big.Int).Rand(rng, r), new(big.Int).Rand(rng, r), new(big.Int).Rand(rng, r)})
	}
	for i, in := range inputs {
		want := denseRounds(in)
		w := &permCircuit{}
		for j := range want {
			w.In[j], w.Out[j] = in[j], want[j]
		}
		if err := test.IsSolved(&permCircuit{}, w, r); err != nil {
			t.Fatalf("input %d: sparse form differs from the original rounds: %v", i, err)
		}
		for j := range want {
			w.Out[j] = new(big.Int).Add(want[j], big.NewInt(1))
			if test.IsSolved(&permCircuit{}, w, r) == nil {
				t.Fatalf("input %d: wrong output cell %d accepted", i, j)
			}
			w.Out[j] = want[j]
		}
	}
}

// TestPermutePlonkGates pins the size in PLONK gates, the reason for the sparse form.
func TestPermutePlonkGates(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), scs.NewBuilder, &permCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	if n := ccs.GetNbConstraints(); n > 530 {
		t.Fatalf("permutation and output check take %d gates, want at most 530 (831 with dense rounds)", n)
	}
}
