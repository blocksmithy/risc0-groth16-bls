package serialize

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/fft"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	plonkbls "github.com/consensys/gnark/backend/plonk/bls12-381"
)

// PlonkVKMagic starts a portable PLONK verifying key, so that it cannot be taken for a Groth16 one.
const PlonkVKMagic = "BLSPLNK1"

// nFixedClaims is the number of values opened at ζ besides the Qcp: the linearised polynomial, l, r,
// o, S1, S2.
const nFixedClaims = 6

// EncodePlonkVK writes the portable PLONK v1 verifying key. Integers are big-endian, points are
// compressed, scalars are 32 bytes big-endian:
//
//	"BLSPLNK1"(8) || u64 n || u32 nbPublic || ω(32) || u(32)
//	|| [S1] [S2] [S3] [Ql] [Qr] [Qm] [Qo] [Qk] (48 each)
//	|| u32 nC || for j<nC: [Qcp_j](48) || u64 row_j
//	|| [τ]₂(96)
//
// n is the domain size, ω its generator, u the coset shift of the permutation argument. Row_j is the
// position of commitment j among the gates, counted after the nbPublic public-input rows. The KZG key
// uses the standard generators of G1 and G2, which are therefore not part of the format.
func EncodePlonkVK(w io.Writer, vk *plonkbls.VerifyingKey) error {
	_, _, g1, g2 := curve.Generators()
	if !vk.Kzg.G1.Equal(&g1) || !vk.Kzg.G2[0].Equal(&g2) {
		return errors.New("the KZG key does not use the standard generators")
	}
	if len(vk.Qcp) != len(vk.CommitmentConstraintIndexes) {
		return fmt.Errorf("vk has %d Qcp but %d commitment indexes", len(vk.Qcp), len(vk.CommitmentConstraintIndexes))
	}
	if vk.NbPublicVariables > 1<<31 {
		return fmt.Errorf("%d public inputs", vk.NbPublicVariables)
	}
	var b bytes.Buffer
	b.WriteString(PlonkVKMagic)
	b.Write(binary.BigEndian.AppendUint64(nil, vk.Size))
	b.Write(binary.BigEndian.AppendUint32(nil, uint32(vk.NbPublicVariables)))
	b.Write(vk.Generator.Marshal())
	b.Write(vk.CosetShift.Marshal())
	for _, p := range []curve.G1Affine{vk.S[0], vk.S[1], vk.S[2], vk.Ql, vk.Qr, vk.Qm, vk.Qo, vk.Qk} {
		_ = writeG1(&b, p)
	}
	b.Write(binary.BigEndian.AppendUint32(nil, uint32(len(vk.Qcp))))
	for j := range vk.Qcp {
		_ = writeG1(&b, vk.Qcp[j])
		b.Write(binary.BigEndian.AppendUint64(nil, vk.CommitmentConstraintIndexes[j]))
	}
	_ = writeG2(&b, vk.Kzg.G2[1])
	_, err := w.Write(b.Bytes())
	return err
}

// DecodePlonkVK reads a portable PLONK verifying key and rebuilds everything gnark derives from it. It
// accepts exactly the bytes EncodePlonkVK writes.
func DecodePlonkVK(data []byte) (*plonkbls.VerifyingKey, error) {
	r := plonkReader{b: data}
	if string(r.take(8)) != PlonkVKMagic {
		return nil, errors.New("not a portable PLONK verifying key")
	}
	var vk plonkbls.VerifyingKey
	vk.Size = r.u64()
	vk.NbPublicVariables = uint64(r.u32())
	vk.Generator = r.scalar()
	vk.CosetShift = r.scalar()
	for _, p := range []*kzg.Digest{&vk.S[0], &vk.S[1], &vk.S[2], &vk.Ql, &vk.Qr, &vk.Qm, &vk.Qo, &vk.Qk} {
		*p = r.g1()
	}
	vk.Qcp = []kzg.Digest{}
	for range r.count(48 + 8) {
		vk.Qcp = append(vk.Qcp, r.g1())
		vk.CommitmentConstraintIndexes = append(vk.CommitmentConstraintIndexes, r.u64())
	}
	tau2 := r.g2()
	if err := r.finish(); err != nil {
		return nil, fmt.Errorf("plonk vk: %w", err)
	}

	if vk.Size < 2 || vk.Size > 1<<32 || vk.Size&(vk.Size-1) != 0 {
		return nil, fmt.Errorf("plonk vk: domain size %d", vk.Size)
	}
	if vk.NbPublicVariables >= vk.Size {
		return nil, fmt.Errorf("plonk vk: %d public inputs in a domain of %d", vk.NbPublicVariables, vk.Size)
	}
	for _, row := range vk.CommitmentConstraintIndexes {
		if row >= vk.Size-vk.NbPublicVariables {
			return nil, fmt.Errorf("plonk vk: commitment row %d is outside the domain", row)
		}
	}
	domain := fft.NewDomain(vk.Size, fft.WithoutPrecompute())
	if !vk.Generator.Equal(&domain.Generator) || !vk.CosetShift.Equal(&domain.FrMultiplicativeGen) {
		return nil, errors.New("plonk vk: unexpected domain generator or coset shift")
	}
	_, _, g1, g2 := curve.Generators()
	// Points a real setup does not put at the identity, as in the Rust verifier: S1..S3 commit to
	// the wiring permutation, whose values on the domain are nonzero; each Qcp commits to a selector
	// that is 1 on its commitment row; [τ]₂ at the identity or at ±[1]₂ (τ = ±1) leaves the KZG
	// openings without a secret point. Ql, Qr, Qm, Qo and Qk may be the identity, as they are for
	// a circuit in which that selector is zero.
	for i := range vk.S {
		if vk.S[i].IsInfinity() {
			return nil, fmt.Errorf("plonk vk: S%d is the identity", i+1)
		}
	}
	for i := range vk.Qcp {
		if vk.Qcp[i].IsInfinity() {
			return nil, fmt.Errorf("plonk vk: Qcp[%d] is the identity", i)
		}
	}
	var negG2 curve.G2Affine
	negG2.Neg(&g2)
	if tau2.IsInfinity() || tau2.Equal(&g2) || tau2.Equal(&negG2) {
		return nil, errors.New("plonk vk: [tau]_2 is the identity or ±[1]_2")
	}
	vk.SizeInv = domain.CardinalityInv
	vk.Kzg.G1 = g1
	vk.Kzg.G2 = [2]curve.G2Affine{g2, tau2}
	vk.Kzg.Lines[0] = curve.PrecomputeLines(g2)
	vk.Kzg.Lines[1] = curve.PrecomputeLines(tau2)
	return &vk, nil
}

// EncodePlonkProof writes the portable PLONK v1 proof:
//
//	[L] [R] [O] [Z] [H0] [H1] [H2] (48 each)
//	|| u32 nC || for j<nC: [Bsb22_j](48)
//	|| [W_ζ](48) || (6+nC) values at ζ: lin, l, r, o, s1, s2, qcp_j (32 each)
//	|| [W_ζω](48) || z(ζω)(32)
//
// 740 bytes for our circuit (nC = 1).
func EncodePlonkProof(w io.Writer, p *plonkbls.Proof) error {
	nC := len(p.Bsb22Commitments)
	if len(p.BatchedProof.ClaimedValues) != nFixedClaims+nC {
		return fmt.Errorf("proof has %d values for %d commitments", len(p.BatchedProof.ClaimedValues), nC)
	}
	var b bytes.Buffer
	for _, pt := range []curve.G1Affine{p.LRO[0], p.LRO[1], p.LRO[2], p.Z, p.H[0], p.H[1], p.H[2]} {
		_ = writeG1(&b, pt)
	}
	b.Write(binary.BigEndian.AppendUint32(nil, uint32(nC)))
	for _, pt := range p.Bsb22Commitments {
		_ = writeG1(&b, pt)
	}
	_ = writeG1(&b, p.BatchedProof.H)
	for i := range p.BatchedProof.ClaimedValues {
		b.Write(p.BatchedProof.ClaimedValues[i].Marshal())
	}
	_ = writeG1(&b, p.ZShiftedOpening.H)
	b.Write(p.ZShiftedOpening.ClaimedValue.Marshal())
	_, err := w.Write(b.Bytes())
	return err
}

// DecodePlonkProof reads a portable PLONK proof. It accepts exactly the bytes EncodePlonkProof writes.
func DecodePlonkProof(data []byte) (*plonkbls.Proof, error) {
	r := plonkReader{b: data}
	var p plonkbls.Proof
	for _, pt := range []*kzg.Digest{&p.LRO[0], &p.LRO[1], &p.LRO[2], &p.Z, &p.H[0], &p.H[1], &p.H[2]} {
		*pt = r.g1()
	}
	nC := r.count(48 + 32)
	p.Bsb22Commitments = []kzg.Digest{}
	for range nC {
		p.Bsb22Commitments = append(p.Bsb22Commitments, r.g1())
	}
	p.BatchedProof.H = r.g1()
	for range nFixedClaims + nC {
		p.BatchedProof.ClaimedValues = append(p.BatchedProof.ClaimedValues, r.scalar())
	}
	p.ZShiftedOpening.H = r.g1()
	p.ZShiftedOpening.ClaimedValue = r.scalar()
	if err := r.finish(); err != nil {
		return nil, fmt.Errorf("plonk proof: %w", err)
	}
	return &p, nil
}

// DecodePortablePublic reads what EncodePortablePublic writes, for native scalars (one limb each).
func DecodePortablePublic(data []byte) (fr.Vector, error) {
	r := plonkReader{b: data}
	n := r.u32()
	if limbs := r.u32(); r.err == nil && limbs != NLimbsPerScalarNative {
		return nil, fmt.Errorf("public inputs: %d limbs per scalar, want %d", limbs, NLimbsPerScalarNative)
	}
	if r.err == nil && uint64(len(r.b)) != 32*uint64(n) {
		return nil, fmt.Errorf("public inputs: %d bytes for %d scalars", len(r.b), n)
	}
	out := fr.Vector{}
	for r.err == nil && len(r.b) > 0 {
		out = append(out, r.scalar())
	}
	if err := r.finish(); err != nil {
		return nil, fmt.Errorf("public inputs: %w", err)
	}
	return out, nil
}

// plonkReader reads canonical encodings. The first error sticks and is returned by finish.
type plonkReader struct {
	b   []byte
	err error
}

var errShort = errors.New("input is too short")

func (r *plonkReader) take(n int) []byte {
	if r.err != nil || len(r.b) < n {
		if r.err == nil {
			r.err = errShort
		}
		return make([]byte, n)
	}
	s := r.b[:n]
	r.b = r.b[n:]
	return s
}

func (r *plonkReader) u32() uint32 { return binary.BigEndian.Uint32(r.take(4)) }
func (r *plonkReader) u64() uint64 { return binary.BigEndian.Uint64(r.take(8)) }

// count reads the number of entries that follow and refuses more than the input can hold.
func (r *plonkReader) count(entrySize int) int {
	n := r.u32()
	if r.err == nil && uint64(n)*uint64(entrySize) > uint64(len(r.b)) {
		r.err = errShort
	}
	if r.err != nil {
		return 0
	}
	return int(n)
}

func (r *plonkReader) scalar() (e fr.Element) {
	b := r.take(fr.Bytes)
	if r.err == nil {
		if err := e.SetBytesCanonical(b); err != nil {
			r.err = err
		}
	}
	return e
}

func (r *plonkReader) g1() (p curve.G1Affine) {
	b := r.take(curve.SizeOfG1AffineCompressed)
	if r.err != nil {
		return p
	}
	if _, err := p.SetBytes(b); err != nil {
		r.err = err
	} else if c := p.Bytes(); !bytes.Equal(c[:], b) {
		r.err = errors.New("point is not in canonical compressed form")
	}
	return p
}

func (r *plonkReader) g2() (p curve.G2Affine) {
	b := r.take(curve.SizeOfG2AffineCompressed)
	if r.err != nil {
		return p
	}
	if _, err := p.SetBytes(b); err != nil {
		r.err = err
	} else if c := p.Bytes(); !bytes.Equal(c[:], b) {
		r.err = errors.New("point is not in canonical compressed form")
	}
	return p
}

func (r *plonkReader) finish() error {
	if r.err == nil && len(r.b) != 0 {
		r.err = fmt.Errorf("%d bytes after the last field", len(r.b))
	}
	return r.err
}
