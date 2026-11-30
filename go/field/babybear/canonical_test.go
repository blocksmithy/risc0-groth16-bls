package babybear

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/test"
)

// Tests for canonicalBits (the F1 canonicality check, transcribed from RISC0's v3.1.0
// BitAndElemImpl::verifyCanonical - see babybear.go).
//
//   - TestCanonicalPredicateExhaustive proves the PREDICATE by exhaustion: over every 31-bit v (the
//     domain ToBinary(v, 31) enforces), (b27·b28·b29·b30)·low27 == 0  <=>  v < p.
//   - TestCanonicalBoundaries checks the CIRCUIT implements that predicate, on the real compiled
//     R1CS, at every boundary class of the argument.
//   - TestCanonicalRandomized compares the circuit with v < p on seeded random values concentrated
//     around and above p.

func TestCanonicalPredicateExhaustive(t *testing.T) {
	p := modulus().Uint64()
	const lowMask = uint64(1)<<canonicalLowBits - 1
	var accepted uint64
	for v := uint64(0); v < 1<<(canonicalLowBits+canonicalTopBits); v++ {
		tt := uint64(1)
		for i := canonicalLowBits; i < canonicalLowBits+canonicalTopBits; i++ {
			tt *= (v >> i) & 1
		}
		ok := tt*(v&lowMask) == 0 // integer product < 2^27 < r: "== 0 in Fr" is "== 0 in Z"
		if ok != (v < p) {
			t.Fatalf("predicate disagrees with v < p at v = %d (0x%08x): predicate=%v", v, v, ok)
		}
		if ok {
			accepted++
		}
	}
	if accepted != p {
		t.Fatalf("predicate accepts %d values, want exactly p = %d", accepted, p)
	}
}

type canonicalCircuit struct{ V frontend.Variable }

func (c *canonicalCircuit) Define(api frontend.API) error {
	f, err := NewField(api)
	if err != nil {
		return err
	}
	f.IngestElem(c.V) // production entry point (canonicalBits + F2 binding)
	return nil
}

func TestCanonicalBoundaries(t *testing.T) {
	p := modulus().Uint64()
	field := ecc.BLS12_381.ScalarField()
	ccs, err := frontend.Compile(field, r1cs.NewBuilder, &canonicalCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	solve := func(v *big.Int) error {
		w, err := frontend.NewWitness(&canonicalCircuit{V: v}, field)
		if err != nil {
			t.Fatal(err)
		}
		return ccs.IsSolved(w, commitmentStandIn()) // deterministic (see smallfield_soundness_test.go)
	}
	u := func(v uint64) *big.Int { return new(big.Int).SetUint64(v) }

	lowAll := uint64(1)<<canonicalLowBits - 1
	accept := map[string]uint64{
		"0":                                      0,
		"1":                                      1,
		"p-1 (top4 set, low27 = 0)":              p - 1,
		"top4 clear, low27 all ones (0x07ffffff)": lowAll,
	}
	// For each top bit b_j (j = 27..30): that bit clear, the other three set, low27 all ones. These
	// are the largest canonical values whose top4 != 15; a t that ignores b_j would reject them.
	for j := canonicalLowBits; j < canonicalLowBits+canonicalTopBits; j++ {
		v := ((p - 1) &^ (uint64(1) << j)) | lowAll
		accept["top bit b"+string(rune('0'+j/10))+string(rune('0'+j%10))+" clear, low27 all ones"] = v
	}
	for name, v := range accept {
		if v >= p {
			t.Fatalf("test bug: %s = %d is not canonical", name, v)
		}
		if err := solve(u(v)); err != nil {
			t.Errorf("canonical %s = %d rejected: %v", name, v, err)
		}
	}

	// Every value with all four top bits set and a single low bit set is >= p (it is p-1 + 2^k).
	for k := 0; k < canonicalLowBits; k++ {
		v := (p - 1) + uint64(1)<<k
		if err := solve(u(v)); err == nil {
			t.Errorf("non-canonical (p-1)+2^%d = %d accepted", k, v)
		}
	}
	reject := map[string]*big.Int{
		"p":                 u(p),
		"2^31 - 1":          u(1<<31 - 1),
		"2^31":              u(1 << 31),
		"2^32 - 1":          u(1<<32 - 1),
		"r - 1 (native -1)": new(big.Int).Sub(field, big.NewInt(1)),
	}
	for name, v := range reject {
		if err := solve(v); err == nil {
			t.Errorf("non-canonical %s accepted", name)
		}
	}
}

func TestCanonicalRandomized(t *testing.T) {
	p := modulus().Int64()
	rng := rand.New(rand.NewSource(31))
	field := ecc.BLS12_381.ScalarField()
	for i := 0; i < 400; i++ {
		var v int64
		switch i % 3 {
		case 0: // anywhere in [0, 2^31)
			v = rng.Int63n(1 << 31)
		case 1: // within 2^16 of p, both sides
			v = p - (1 << 16) + rng.Int63n(1<<17)
		default: // the rejected gap [p, 2^31)
			v = p + rng.Int63n(1<<31-p)
		}
		err := test.IsSolved(&canonicalCircuit{}, &canonicalCircuit{V: v}, field)
		if (err == nil) != (v < p) {
			t.Fatalf("v = %d: circuit accepted=%v, v < p = %v", v, err == nil, v < p)
		}
	}
}
