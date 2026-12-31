package plonkbls

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/plonk"
	plonkbls "github.com/consensys/gnark/backend/plonk/bls12-381"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"

	"github.com/blocksmithy/risc0-groth16-bls/go/serialize"
)

// Files of a pinned key, in this package and in the directory Setup's caller writes.
const (
	KeyFile = "key.json"
	VKFile  = serialize.VKFile
)

//go:embed key.json
var pinnedKeyJSON []byte

//go:embed vk.portable.bin
var pinnedVK []byte

// CircuitID identifies the PLONK form of the receipt circuit, like circuit_id.json does for the R1CS.
type CircuitID struct {
	Curve      string `json:"curve"`
	NQueries   int    `json:"n_queries"`
	NbGates    int    `json:"nb_gates"`
	NbPublic   int    `json:"nb_public_variables"`
	DomainSize uint64 `json:"domain_size"`
	SCSBytes   int64  `json:"scs_serialized_bytes"`
	SCSSHA256  string `json:"scs_sha256"`
}

// KeyID is a pinned verifying key and what it was computed from.
type KeyID struct {
	Circuit  CircuitID `json:"circuit"`
	TauG2    string    `json:"tau_g2"`
	VKSHA256 string    `json:"vk_sha256"` // of vk.portable.bin
}

// Pinned returns the key this build accepts outside development mode, after checking that its two
// files belong together.
func Pinned() (KeyID, *plonkbls.VerifyingKey, error) {
	return parsePin(pinnedKeyJSON, pinnedVK)
}

func parsePin(keyJSON, vkBytes []byte) (KeyID, *plonkbls.VerifyingKey, error) {
	var id KeyID
	if err := json.Unmarshal(keyJSON, &id); err != nil {
		return id, nil, fmt.Errorf("pinned %s: %w", KeyFile, err)
	}
	if got := SHA256Hex(vkBytes); got != id.VKSHA256 {
		return id, nil, fmt.Errorf("pinned %s has sha256 %s, %s says %s", VKFile, got, KeyFile, id.VKSHA256)
	}
	vk, err := serialize.DecodePlonkVK(vkBytes)
	if err != nil {
		return id, nil, fmt.Errorf("pinned %s: %w", VKFile, err)
	}
	tau2 := vk.Kzg.G2[1].Bytes()
	if got := hex.EncodeToString(tau2[:]); got != id.TauG2 || got != FilecoinTauG2 {
		return id, nil, fmt.Errorf("pinned %s is not built on the Filecoin parameters", VKFile)
	}
	return id, vk, nil
}

// CheckPinned returns an error unless vk is exactly the pinned key.
func CheckPinned(vk *plonkbls.VerifyingKey) error {
	if _, _, err := Pinned(); err != nil {
		return err
	}
	got, err := PortableVK(vk)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, pinnedVK) {
		return fmt.Errorf("verifying key %s is not the pinned one (%s)", SHA256Hex(got), SHA256Hex(pinnedVK))
	}
	return nil
}

// Identify fingerprints a compiled circuit.
func Identify(ccs constraint.ConstraintSystem, nQueries int) (CircuitID, error) {
	h := sha256.New()
	n, err := ccs.WriteTo(h)
	if err != nil {
		return CircuitID{}, fmt.Errorf("serialize: %w", err)
	}
	return CircuitID{
		Curve:      "BLS12-381",
		NQueries:   nQueries,
		NbGates:    ccs.GetNbConstraints(),
		NbPublic:   ccs.GetNbPublicVariables(),
		DomainSize: DomainSize(ccs),
		SCSBytes:   n,
		SCSSHA256:  hex.EncodeToString(h.Sum(nil)),
	}, nil
}

// DomainSize is the size of the evaluation domain the circuit needs.
func DomainSize(ccs constraint.ConstraintSystem) uint64 {
	_, lagrange := plonk.SRSSize(ccs)
	return uint64(lagrange)
}

// Setup computes the proving key, which contains the verifying key. It uses no secrets: the same circuit
// and parameters always give the same key.
func Setup(ccs constraint.ConstraintSystem, srs *SRS) (*plonkbls.ProvingKey, error) {
	pk, _, err := plonk.Setup(ccs, &srs.Canonical, &srs.Lagrange)
	if err != nil {
		return nil, err
	}
	return pk.(*plonkbls.ProvingKey), nil
}

// Prove proves the assignment and checks the result the way a receiver would: from the portable bytes
// only. It returns the portable verifying key, proof and public inputs.
func Prove(ccs constraint.ConstraintSystem, pk *plonkbls.ProvingKey, w witness.Witness) (vk, proof, public []byte, err error) {
	p, err := plonk.Prove(ccs, pk, w)
	if err != nil {
		return nil, nil, nil, err
	}
	if vk, err = PortableVK(pk.Vk); err != nil {
		return nil, nil, nil, err
	}
	var buf bytes.Buffer
	if err = serialize.EncodePlonkProof(&buf, p.(*plonkbls.Proof)); err != nil {
		return nil, nil, nil, err
	}
	proof = buf.Bytes()
	pub, err := w.Public()
	if err != nil {
		return nil, nil, nil, err
	}
	pubBin, err := pub.MarshalBinary()
	if err != nil {
		return nil, nil, nil, err
	}
	var pubBuf bytes.Buffer
	if err = serialize.EncodePortablePublic(&pubBuf, pubBin, uint32(pk.Vk.NbPublicVariables), serialize.NLimbsPerScalarNative); err != nil {
		return nil, nil, nil, err
	}
	public = pubBuf.Bytes()
	if err = Verify(vk, proof, public); err != nil {
		return nil, nil, nil, fmt.Errorf("self-check of the new proof: %w", err)
	}
	return vk, proof, public, nil
}

// Verify checks a portable proof against a portable verifying key and public inputs. It says nothing
// about what was proven: the caller has to compare the public inputs with the statement it expects.
func Verify(vkBytes, proofBytes, publicBytes []byte) error {
	vk, err := serialize.DecodePlonkVK(vkBytes)
	if err != nil {
		return err
	}
	proof, err := serialize.DecodePlonkProof(proofBytes)
	if err != nil {
		return err
	}
	public, err := serialize.DecodePortablePublic(publicBytes)
	if err != nil {
		return err
	}
	pub, err := witness.New(ecc.BLS12_381.ScalarField())
	if err != nil {
		return err
	}
	if err := pub.Fill(len(public), 0, values(public)); err != nil {
		return err
	}
	return plonk.Verify(proof, vk, pub)
}

func values(v fr.Vector) <-chan any {
	c := make(chan any, len(v))
	for i := range v {
		c <- v[i]
	}
	close(c)
	return c
}

// PortableVK returns the portable encoding of vk.
func PortableVK(vk *plonkbls.VerifyingKey) ([]byte, error) {
	if vk == nil {
		return nil, errors.New("no verifying key")
	}
	var b bytes.Buffer
	if err := serialize.EncodePlonkVK(&b, vk); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// SHA256Hex returns the lowercase hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
