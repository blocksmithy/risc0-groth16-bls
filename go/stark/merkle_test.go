package stark

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/test"
)

type merkleCircuit struct {
	Pos      frontend.Variable
	Leaf     []frontend.Variable
	Siblings []frontend.Variable
	Top      []frontend.Variable
	nbits    int
}

func (c *merkleCircuit) Define(api frontend.API) error {
	MerkleVerify(api, c.Pos, c.nbits, c.Leaf, c.Siblings, c.Top)
	return nil
}

func toVars(ss []string) []frontend.Variable {
	out := make([]frontend.Variable, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// TestMerkleVerify checks the in-circuit Merkle opening against a reference tree built with
// the validated poseidon_bls hash (prototype/merkle/gen_merkle_ref.py), matching risc0
// verify/merkle.rs conventions (leaf hash, bottom-up fold, top-row compare).
func TestMerkleVerify(t *testing.T) {
	data, err := os.ReadFile("testdata/merkle_ref.json")
	if err != nil {
		t.Fatal(err)
	}
	var ref struct {
		Nbits    int      `json:"nbits"`
		ColSize  int      `json:"col_size"`
		TopSize  int      `json:"top_size"`
		Pos      int      `json:"pos"`
		Leaf     []string `json:"leaf"`
		Siblings []string `json:"siblings"`
		Top      []string `json:"top"`
	}
	if err := json.Unmarshal(data, &ref); err != nil {
		t.Fatal(err)
	}

	assignment := &merkleCircuit{
		nbits:    ref.Nbits,
		Pos:      ref.Pos,
		Leaf:     toVars(ref.Leaf),
		Siblings: toVars(ref.Siblings),
		Top:      toVars(ref.Top),
	}
	empty := &merkleCircuit{
		nbits:    ref.Nbits,
		Leaf:     make([]frontend.Variable, len(ref.Leaf)),
		Siblings: make([]frontend.Variable, len(ref.Siblings)),
		Top:      make([]frontend.Variable, len(ref.Top)),
	}
	if err := test.IsSolved(empty, assignment, ecc.BLS12_381.ScalarField()); err != nil {
		t.Fatal(err)
	}

	// Soundness: tampering a sibling must make the opening unsatisfiable.
	bad := &merkleCircuit{
		nbits:    ref.Nbits,
		Pos:      ref.Pos,
		Leaf:     toVars(ref.Leaf),
		Siblings: toVars(ref.Siblings),
		Top:      toVars(ref.Top),
	}
	bad.Siblings[0] = "123456789"
	if err := test.IsSolved(empty, bad, ecc.BLS12_381.ScalarField()); err == nil {
		t.Fatal("expected tampered Merkle opening to be rejected")
	}
}

type merkleShapeCircuit struct {
	Pos      frontend.Variable
	Siblings []frontend.Variable
	Top      []frontend.Variable
	nbits    int
}

func (c *merkleShapeCircuit) Define(api frontend.API) error {
	MerkleVerifyFromLeafHash(api, c.Pos, c.nbits, 0, c.Siblings, c.Top)
	return nil
}

type merkleRootShapeCircuit struct{ Top []frontend.Variable }

func (c *merkleRootShapeCircuit) Define(api frontend.API) error {
	MerkleRoot(api, c.Top)
	return nil
}

// buildFails reports whether building the circuit stops with the given message, whether gnark
// returns the panic as an error or passes it on.
func buildFails(t *testing.T, c frontend.Circuit, want string) (failed bool) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			failed = strings.Contains(fmt.Sprint(r), want)
		}
	}()
	_, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, c)
	return err != nil && strings.Contains(err.Error(), want)
}

// TestMerkleShapeChecks: a sibling path or top row whose size does not fit the tree stops the
// circuit build. The sizes of the production circuit (20-bit positions with 15 siblings and a
// top row of 32; FRI trees of 16, 12 and 8 bits with 11, 7 and 3 siblings) build.
func TestMerkleShapeChecks(t *testing.T) {
	vars := func(n int) []frontend.Variable { return make([]frontend.Variable, n) }
	for _, ok := range [][2]int{{20, 15}, {16, 11}, {12, 7}, {8, 3}} {
		c := &merkleShapeCircuit{Siblings: vars(ok[1]), Top: vars(32), nbits: ok[0]}
		if _, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, c); err != nil {
			t.Fatalf("nbits %d with %d siblings: %v", ok[0], ok[1], err)
		}
	}
	for _, bad := range []struct{ nbits, siblings, top int }{
		{20, 15, 16}, {20, 15, 64}, {20, 14, 32}, {20, 21, 1}, {8, 3, 31},
	} {
		c := &merkleShapeCircuit{Siblings: vars(bad.siblings), Top: vars(bad.top), nbits: bad.nbits}
		if !buildFails(t, c, "MerkleVerifyFromLeafHash") {
			t.Errorf("nbits %d, %d siblings, top row %d: the circuit was built", bad.nbits, bad.siblings, bad.top)
		}
	}
	for _, n := range []int{0, 3, 31, 33} {
		if !buildFails(t, &merkleRootShapeCircuit{Top: vars(n)}, "MerkleRoot") {
			t.Errorf("MerkleRoot over %d digests: the circuit was built", n)
		}
	}
}
