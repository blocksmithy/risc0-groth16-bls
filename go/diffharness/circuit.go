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

	"github.com/pitcon/stark-to-snark-bls/go/stark"
)

// CircuitOracle decides seals with the compiled production R1CS (stark.ReceiptTemplate(50), the
// constraint system the ceremony keys), not with gnark's test engine.
type CircuitOracle struct {
	ccs              constraint.ConstraintSystem
	claimLo, claimHi *big.Int
}

// NewCircuitOracle compiles the production circuit (about a minute) for the given claim digest.
func NewCircuitOracle(claimDigestHex string) (*CircuitOracle, error) {
	lo, hi, err := SplitDigest(claimDigestHex)
	if err != nil {
		return nil, err
	}
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, stark.ReceiptTemplate(nQueries))
	if err != nil {
		return nil, err
	}
	return &CircuitOracle{ccs: ccs, claimLo: lo, claimHi: hi}, nil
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

// Decide returns the circuit's verdict on one seal: the seal is mapped to a witness exactly as the
// prover does (stark.AssignReceipt), the public inputs are pinned to the statement (control root,
// control id, claim digest), and the R1CS is solved with honest hints. Accept means the circuit has
// a satisfying witness for this seal and statement.
func (o *CircuitOracle) Decide(seal []uint32) (v Verdict) {
	defer func() {
		if r := recover(); r != nil {
			v = Verdict{Stage: "panic", Reason: truncate(fmt.Sprint(r))}
		}
	}()
	c, err := stark.AssignReceipt(seal, nQueries)
	if err != nil {
		return Verdict{Stage: StageAssign, Reason: truncate(err.Error())}
	}
	c.ClaimDigestLow, c.ClaimDigestHigh = o.claimLo, o.claimHi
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
