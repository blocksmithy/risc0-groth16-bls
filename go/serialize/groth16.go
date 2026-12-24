package serialize

import (
	"bytes"
	"errors"
	"fmt"
	"math"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/pedersen"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
)

// Bounded decoders for the Groth16 files: the portable v2 encodings this package writes and the
// compressed gnark encodings (WriteTo) of a verifying key, a proof and a public witness.
//
// gnark's own ReadFrom sizes its slices from u32 counts in the input before it reads the entries, so
// a short hostile file can ask for hundreds of GB. These decoders take the whole input as a byte
// slice, refuse every count that asks for more entries than the remaining bytes can hold, decode each
// point with its curve and subgroup check, and require canonical compressed points and the input to
// be consumed to the last byte.

// Sizes of the Groth16 files of the receipt circuit: five public inputs and one commitment that
// commits to no public input.
const (
	PortableVKSize     = 876 // vk.portable.bin
	PortableProofSize  = 388 // proof.portable.bin
	PortablePublicSize = 168 // public.portable.bin
	GnarkVKSize        = 976 // vk.bin
	GnarkProofSize     = 292 // proof.bin
	GnarkPublicSize    = 172 // public.bin
)

// DecodePortableVK reads what EncodePortableVK writes and prepares the key for groth16.Verify. The
// two G1 points the format leaves out (β and δ in G1) are not used by verification and stay zero.
func DecodePortableVK(data []byte) (*groth16bls.VerifyingKey, error) {
	r := plonkReader{b: data}
	var vk groth16bls.VerifyingKey
	vk.G1.Alpha = r.g1()
	vk.G2.Beta = r.g2()
	vk.G2.Gamma = r.g2()
	vk.G2.Delta = r.g2()
	vk.G1.K = []curve.G1Affine{}
	for range r.count(curve.SizeOfG1AffineCompressed) {
		vk.G1.K = append(vk.G1.K, r.g1())
	}
	nC := r.count(2*curve.SizeOfG2AffineCompressed + 4)
	vk.CommitmentKeys = []pedersen.VerifyingKey{}
	vk.PublicAndCommitmentCommitted = [][]int{}
	for range nC {
		var ck pedersen.VerifyingKey
		ck.G = r.g2()
		ck.GSigmaNeg = r.g2()
		idx := []int{}
		for range r.count(4) {
			idx = append(idx, int(r.u32()))
		}
		vk.CommitmentKeys = append(vk.CommitmentKeys, ck)
		vk.PublicAndCommitmentCommitted = append(vk.PublicAndCommitmentCommitted, idx)
	}
	if err := r.finish(); err != nil {
		return nil, fmt.Errorf("portable vk: %w", err)
	}
	if err := checkVKShape(&vk, false); err != nil {
		return nil, fmt.Errorf("portable vk: %w", err)
	}
	if err := vk.Precompute(); err != nil {
		return nil, fmt.Errorf("portable vk: %w", err)
	}
	return &vk, nil
}

// DecodePortableProof reads what EncodePortableProof writes. The uncompressed copy of each commitment
// has to encode the same point as the compressed one.
func DecodePortableProof(data []byte) (*groth16bls.Proof, error) {
	r := plonkReader{b: data}
	var p groth16bls.Proof
	p.Ar = r.g1()
	p.Bs = r.g2()
	p.Krs = r.g1()
	p.Commitments = []curve.G1Affine{}
	for range r.count(curve.SizeOfG1AffineCompressed + curve.SizeOfG1AffineUncompressed) {
		c := r.g1()
		raw := r.take(curve.SizeOfG1AffineUncompressed)
		if r.err == nil && !bytes.Equal(raw, c.Marshal()) {
			r.err = errors.New("the uncompressed copy of a commitment is not the compressed point")
		}
		p.Commitments = append(p.Commitments, c)
	}
	p.CommitmentPok = r.g1()
	if err := r.finish(); err != nil {
		return nil, fmt.Errorf("portable proof: %w", err)
	}
	return &p, nil
}

// DecodeGnarkVK reads a verifying key in gnark's compressed encoding (VerifyingKey.WriteTo, the
// vk.bin files) and prepares it for groth16.Verify. The input has to be the exact bytes WriteTo
// writes for the decoded key.
func DecodeGnarkVK(data []byte) (*groth16bls.VerifyingKey, error) {
	r := plonkReader{b: data}
	var vk groth16bls.VerifyingKey
	vk.G1.Alpha = r.g1()
	vk.G1.Beta = r.g1()
	vk.G2.Beta = r.g2()
	vk.G2.Gamma = r.g2()
	vk.G1.Delta = r.g1()
	vk.G2.Delta = r.g2()
	vk.G1.K = []curve.G1Affine{}
	for range r.count(curve.SizeOfG1AffineCompressed) {
		vk.G1.K = append(vk.G1.K, r.g1())
	}
	vk.PublicAndCommitmentCommitted = [][]int{}
	for range r.count(4) {
		idx := []int{}
		for range r.count(8) {
			v := r.u64()
			if r.err == nil && v > math.MaxInt32 {
				r.err = fmt.Errorf("committed index %d", v)
			}
			idx = append(idx, int(v))
		}
		vk.PublicAndCommitmentCommitted = append(vk.PublicAndCommitmentCommitted, idx)
	}
	vk.CommitmentKeys = []pedersen.VerifyingKey{}
	for range r.count(2 * curve.SizeOfG2AffineCompressed) {
		var ck pedersen.VerifyingKey
		ck.G = r.g2()
		ck.GSigmaNeg = r.g2()
		vk.CommitmentKeys = append(vk.CommitmentKeys, ck)
	}
	if err := r.finish(); err != nil {
		return nil, fmt.Errorf("gnark vk: %w", err)
	}
	if err := checkVKShape(&vk, true); err != nil {
		return nil, fmt.Errorf("gnark vk: %w", err)
	}
	if err := vk.Precompute(); err != nil {
		return nil, fmt.Errorf("gnark vk: %w", err)
	}
	var again bytes.Buffer
	if _, err := vk.WriteTo(&again); err != nil {
		return nil, fmt.Errorf("gnark vk: re-encode: %w", err)
	}
	if !bytes.Equal(again.Bytes(), data) {
		return nil, errors.New("gnark vk: not in gnark's canonical encoding")
	}
	return &vk, nil
}

// DecodeGnarkProof reads a proof in gnark's compressed encoding (Proof.WriteTo, the proof.bin
// files). The input has to be the exact bytes WriteTo writes for the decoded proof.
func DecodeGnarkProof(data []byte) (*groth16bls.Proof, error) {
	r := plonkReader{b: data}
	var p groth16bls.Proof
	p.Ar = r.g1()
	p.Bs = r.g2()
	p.Krs = r.g1()
	p.Commitments = []curve.G1Affine{}
	for range r.count(curve.SizeOfG1AffineCompressed) {
		p.Commitments = append(p.Commitments, r.g1())
	}
	p.CommitmentPok = r.g1()
	if err := r.finish(); err != nil {
		return nil, fmt.Errorf("gnark proof: %w", err)
	}
	var again bytes.Buffer
	if _, err := p.WriteTo(&again); err != nil {
		return nil, fmt.Errorf("gnark proof: re-encode: %w", err)
	}
	if !bytes.Equal(again.Bytes(), data) {
		return nil, errors.New("gnark proof: not in gnark's canonical encoding")
	}
	return &p, nil
}

// DecodeGnarkPublic reads a public witness in gnark's encoding (witness.WriteTo of a public witness,
// the public.bin files): u32 nbPublic || u32 nbSecret = 0 || u32 n = nbPublic || n scalars, each
// 32 bytes big-endian and below r.
func DecodeGnarkPublic(data []byte) (fr.Vector, error) {
	r := plonkReader{b: data}
	nbPublic := r.u32()
	if nbSecret := r.u32(); r.err == nil && nbSecret != 0 {
		return nil, fmt.Errorf("public witness: %d secret values", nbSecret)
	}
	if n := r.u32(); r.err == nil && n != nbPublic {
		return nil, fmt.Errorf("public witness: %d values for %d public inputs", n, nbPublic)
	}
	if r.err == nil && uint64(len(r.b)) != fr.Bytes*uint64(nbPublic) {
		return nil, fmt.Errorf("public witness: %d bytes for %d scalars", len(r.b), nbPublic)
	}
	out := fr.Vector{}
	for r.err == nil && len(r.b) > 0 {
		out = append(out, r.scalar())
	}
	if err := r.finish(); err != nil {
		return nil, fmt.Errorf("public witness: %w", err)
	}
	return out, nil
}

// checkVKShape refuses keys groth16.Verify cannot use: fewer K points than the one-wire and the
// commitments need, a commitment count that differs between the two lists, or a committed index
// outside the public inputs.
func checkVKShape(vk *groth16bls.VerifyingKey, gnarkLayout bool) error {
	nC := len(vk.CommitmentKeys)
	if len(vk.PublicAndCommitmentCommitted) != nC {
		return fmt.Errorf("%d commitment keys but %d committed lists", nC, len(vk.PublicAndCommitmentCommitted))
	}
	if len(vk.G1.K) < 1+nC {
		return fmt.Errorf("%d K points for %d commitments", len(vk.G1.K), nC)
	}
	nPublic := len(vk.G1.K) - 1 - nC
	for _, idxs := range vk.PublicAndCommitmentCommitted {
		for _, i := range idxs {
			if i < 1 || i > nPublic {
				return fmt.Errorf("committed index %d outside the %d public inputs", i, nPublic)
			}
		}
	}
	return checkKeyPoints(vk, gnarkLayout)
}

// checkKeyPoints refuses a key point at the identity, which takes its term out of the pairing
// equation. With G and GSigmaNeg both at the identity the commitment check holds for any
// commitment and proof of knowledge; with gamma = 1, as in the MPC setup, a key built that way
// lets other public inputs pass. G and GSigmaNeg must also be independent: GSigmaNeg = ±G means
// sigma = ∓1, which the prover then knows. The Rust verifier makes the same checks. beta_g1 and
// delta_g1 are part of gnark's own layout and not of the portable one.
func checkKeyPoints(vk *groth16bls.VerifyingKey, gnarkLayout bool) error {
	g1 := map[string]*curve.G1Affine{"alpha_g1": &vk.G1.Alpha}
	if gnarkLayout {
		g1["beta_g1"], g1["delta_g1"] = &vk.G1.Beta, &vk.G1.Delta
	}
	for name, p := range g1 {
		if p.IsInfinity() {
			return fmt.Errorf("%s is the identity", name)
		}
	}
	for name, p := range map[string]*curve.G2Affine{"beta_g2": &vk.G2.Beta, "gamma_g2": &vk.G2.Gamma, "delta_g2": &vk.G2.Delta} {
		if p.IsInfinity() {
			return fmt.Errorf("%s is the identity", name)
		}
	}
	for i := range vk.G1.K {
		if vk.G1.K[i].IsInfinity() {
			return fmt.Errorf("K[%d] is the identity", i)
		}
	}
	for _, ck := range vk.CommitmentKeys {
		if ck.G.IsInfinity() || ck.GSigmaNeg.IsInfinity() {
			return errors.New("a pedersen commitment key point is the identity")
		}
		var neg curve.G2Affine
		neg.Neg(&ck.G)
		if ck.GSigmaNeg.Equal(&ck.G) || ck.GSigmaNeg.Equal(&neg) {
			return errors.New("pedersen GSigmaNeg is G or -G")
		}
	}
	return nil
}
