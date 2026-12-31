package diffharness

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	fcs "github.com/consensys/gnark/frontend/cs"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"

	"github.com/blocksmithy/risc0-groth16-bls/go/stark"
)

// CircuitOracle decides seals with a compiled production constraint system (stark.ReceiptTemplate(50)),
// not with gnark's test engine: the R1CS that Groth16 keys, or the sparse system that PLONK keys.
type CircuitOracle struct {
	ccs constraint.ConstraintSystem
}

// NewCircuitOracle compiles the production circuit as R1CS, the Groth16 form (under a minute).
func NewCircuitOracle() (*CircuitOracle, error) {
	return newCircuitOracle(r1cs.NewBuilder)
}

// NewPlonkCircuitOracle compiles the production circuit as a sparse constraint system, the PLONK form.
// It is compiled from the same template by a different gnark builder, so it is checked on its own.
func NewPlonkCircuitOracle() (*CircuitOracle, error) {
	return newCircuitOracle(scs.NewBuilder)
}

func newCircuitOracle(b frontend.NewBuilder) (*CircuitOracle, error) {
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), b, stark.ReceiptTemplate(nQueries))
	if err != nil {
		return nil, err
	}
	return &CircuitOracle{ccs: ccs}, nil
}

// Publics are the five public inputs in risc0's Groth16 schema order.
type Publics struct{ ControlRootLow, ControlRootHigh, ClaimDigestLow, ClaimDigestHigh, ControlID *big.Int }

// StatementPublics converts a statement to the circuit's public inputs the way a relying party
// does: control root and claim digest by risc0 split_digest, the control id by
// digest_to_fr, which rejects a digest whose little-endian value is >= r. Without that check a
// different 32-byte control id (v + r) would reduce to the same public input.
func StatementPublics(st Statement) (*Publics, error) {
	var p Publics
	var err error
	if p.ControlRootLow, p.ControlRootHigh, err = SplitDigest(st.ControlRoot); err != nil {
		return nil, err
	}
	if p.ClaimDigestLow, p.ClaimDigestHigh, err = SplitDigest(st.ClaimDigest); err != nil {
		return nil, err
	}
	if p.ControlID, err = DigestToFr(st.ControlID); err != nil {
		return nil, err
	}
	return &p, nil
}

// DigestToFr reads a hex RISC0 digest as a little-endian BLS12-381 Fr value (risc0 digest_to_fr),
// rejecting values >= r.
func DigestToFr(h string) (*big.Int, error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("digest %q is not 32 hex bytes", h)
	}
	r := make([]byte, 32)
	for i := range b {
		r[31-i] = b[i]
	}
	v := new(big.Int).SetBytes(r)
	if v.Cmp(blsR) >= 0 {
		return nil, fmt.Errorf("digest %s is not a canonical Fr value (>= r)", h)
	}
	return v, nil
}

// NbConstraints reports the size of the compiled circuit (for provenance).
func (o *CircuitOracle) NbConstraints() int { return o.ccs.GetNbConstraints() }

// SplitDigest returns the (low, high) 128-bit halves of a hex RISC0 digest in risc0 split_digest
// order: low = the first 16 bytes, high = the last 16, each read little-endian.
func SplitDigest(h string) (lo, hi *big.Int, err error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		return nil, nil, fmt.Errorf("digest %q is not 32 hex bytes", h)
	}
	le := func(x []byte) *big.Int {
		r := make([]byte, len(x))
		for i := range x {
			r[len(x)-1-i] = x[i]
		}
		return new(big.Int).SetBytes(r)
	}
	return le(b[:16]), le(b[16:]), nil
}

// commitmentStandIn replaces gnark's bsb22 commitment placeholder, which returns crypto/rand under
// `go test`, with a deterministic hash of its inputs, so verdicts are reproducible. The real value
// is computed by the prover from the committed wires; any fixed function of them exercises the same
// constraints (same stand-in as go/field/babybear/smallfield_soundness_test.go).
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

// Decide returns the circuit's verdict on one seal and statement: the statement is converted to
// public inputs as a relying party does (StatementPublics), the seal is mapped to a witness exactly as
// the prover does (stark.AssignReceipt), and the constraint system is solved with honest hints. Accept means the
// circuit has a satisfying witness for this seal and statement.
func (o *CircuitOracle) Decide(seal []uint32, st Statement) (v Verdict) {
	defer func() {
		if r := recover(); r != nil {
			v = Verdict{Stage: "panic", Reason: truncate(fmt.Sprint(r))}
		}
	}()
	p, err := StatementPublics(st)
	if err != nil {
		return Verdict{Stage: StageStatement, Reason: truncate(err.Error())}
	}
	c, err := stark.AssignReceipt(seal, nQueries)
	if err != nil {
		return Verdict{Stage: StageAssign, Reason: truncate(err.Error())}
	}
	c.ControlRootLow, c.ControlRootHigh = p.ControlRootLow, p.ControlRootHigh
	c.ClaimDigestLow, c.ClaimDigestHigh = p.ClaimDigestLow, p.ClaimDigestHigh
	c.ControlID = p.ControlID
	w, err := frontend.NewWitness(c, ecc.BLS12_381.ScalarField())
	if err != nil {
		return Verdict{Stage: StageAssign, Reason: truncate("witness: " + err.Error())}
	}
	if err := o.ccs.IsSolved(w, commitmentStandIn()); err != nil {
		return Verdict{Stage: StageSolve, Reason: truncate(err.Error())}
	}
	return Verdict{Accept: true}
}

func truncate(s string) string {
	const max = 300
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
