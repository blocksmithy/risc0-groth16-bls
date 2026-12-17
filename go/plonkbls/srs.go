// Package plonkbls is the PLONK (KZG) backend for the same receipt circuit the Groth16 backend proves.
//
// PLONK needs no ceremony of its own. The verifying key is a deterministic function of the circuit and
// of public KZG parameters, so anyone can rebuild it and compare it with the one pinned here (key.json,
// vk.portable.bin). What has to be trusted is that nobody knows the secret τ behind the parameters:
// they come from phase 1 of the Filecoin ceremony, the same source as our Groth16 phase 1.
package plonkbls

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"runtime"
	"sync"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/fft"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/mpcsetup"
)

// FilecoinTauG2 is [τ]₂ of the Filecoin phase 1 (challenge_19), compressed. It identifies the
// parameters completely: with [τ]₂ fixed, ReadCommons' pairing check leaves one possible value for
// every G1 power. Checked on 2026-12-17 against a copy prepared independently of ours, Midnight's
// bls_filecoin_2p19 (2024-11-29): the same [τ]₂ and the same [τ¹..τ⁷]₁.
const FilecoinTauG2 = "b16010f1b3d33aa5f3f608c385400979ed36dc3fab53d3626f519c74d7e1ebef62c9ad35796404ce2fc3ebb42167b5a1" +
	"050ac27c3527072b81af0fa9a683e226da79275f2985c9e89a0db969b76e0b6be94fee874c48586737ad5588cf1e1041"

// extraPowers is how many G1 powers gnark needs beyond the domain size, for the blinded polynomials.
const extraPowers = 3

// SRS holds the KZG parameters for one domain size: domain+3 powers of τ in G1, and the same basis
// in Lagrange form.
type SRS struct {
	Canonical kzg.SRS
	Lagrange  kzg.SRS
}

// ReadCommons reads the KZG parameters for `domain` from a sealed phase-1 file (gnark's
// mpcsetup.SrsCommons, the commons.bin our ceremony tools write) and checks them against
// wantTauG2. Only the part that is needed is read. The layout of the file is
//
//	u64 N || [β]₂(96) || [τ¹..τ²ᴺ⁻²]₁(48 each) || [τ¹..τᴺ⁻¹]₂(96 each) || ...
func ReadCommons(path string, domain uint64, wantTauG2 string) (*SRS, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readCommons(f, domain, wantTauG2)
}

func readCommons(f io.ReaderAt, domain uint64, wantTauG2 string) (*SRS, error) {
	const g1Offset = 8 + 96
	var head [8]byte
	if _, err := f.ReadAt(head[:], 0); err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}
	n := binary.BigEndian.Uint64(head[:])
	if n < 2 || n > 1<<32 {
		return nil, fmt.Errorf("not a phase-1 file: size %d", n)
	}
	if domain+extraPowers > 2*n-1 {
		return nil, fmt.Errorf("the file has %d powers of τ in G1, a domain of %d needs %d", 2*n-1, domain, domain+extraPowers)
	}

	var tau2Bytes [curve.SizeOfG2AffineCompressed]byte
	if _, err := f.ReadAt(tau2Bytes[:], int64(g1Offset+48*(2*n-2))); err != nil {
		return nil, fmt.Errorf("read [τ]₂: %w", err)
	}
	if got := hex.EncodeToString(tau2Bytes[:]); got != wantTauG2 {
		return nil, fmt.Errorf("[τ]₂ is not the expected one\n  want %s\n  got  %s", wantTauG2, got)
	}
	var tau2 curve.G2Affine
	if _, err := tau2.SetBytes(tau2Bytes[:]); err != nil {
		return nil, fmt.Errorf("[τ]₂: %w", err)
	}

	raw := make([]byte, 48*(domain+extraPowers-1))
	if _, err := f.ReadAt(raw, g1Offset); err != nil {
		return nil, fmt.Errorf("read powers of τ: %w", err)
	}
	_, _, g1, _ := curve.Generators()
	powers := make([]curve.G1Affine, domain+extraPowers)
	powers[0] = g1
	if err := decodeG1(raw, powers[1:]); err != nil {
		return nil, err
	}
	return newSRS(powers, tau2, domain)
}

// newSRS checks that powers = [1, τ, τ², …]₁ for the τ in tau2 and derives the Lagrange form.
func newSRS(powers []curve.G1Affine, tau2 curve.G2Affine, domain uint64) (*SRS, error) {
	_, _, g1, g2 := curve.Generators()
	if !powers[0].Equal(&g1) {
		return nil, errors.New("the first power is not the G1 generator")
	}
	if tau2.IsInfinity() {
		return nil, errors.New("τ is zero")
	}
	if err := mpcsetup.SameRatioMany(powers, []curve.G2Affine{g2, tau2}); err != nil {
		return nil, fmt.Errorf("the G1 points are not the powers of τ: %w", err)
	}

	var srs SRS
	srs.Canonical.Pk.G1 = powers
	srs.Canonical.Vk = kzgVerifyingKey(tau2)
	lagrange, err := kzg.ToLagrangeG1(powers[:domain])
	if err != nil {
		return nil, fmt.Errorf("lagrange form: %w", err)
	}
	srs.Lagrange.Pk.G1 = lagrange
	srs.Lagrange.Vk = srs.Canonical.Vk
	if err := srs.checkLagrange(domain); err != nil {
		return nil, err
	}
	return &srs, nil
}

// checkLagrange commits to one random polynomial in both forms. The verifying key is computed from
// the Lagrange form, so an error there would otherwise only show up as a different key.
func (s *SRS) checkLagrange(domain uint64) error {
	values := make([]fr.Element, domain)
	for i := range values {
		if _, err := values[i].SetRandom(); err != nil {
			return err
		}
	}
	a, err := kzg.Commit(values, s.Lagrange.Pk)
	if err != nil {
		return err
	}
	fft.NewDomain(domain).FFTInverse(values, fft.DIF) // coefficients, in bit-reversed order
	fft.BitReverse(values)
	b, err := kzg.Commit(values, s.Canonical.Pk)
	if err != nil {
		return err
	}
	if !a.Equal(&b) {
		return errors.New("the Lagrange form does not match the powers of τ")
	}
	return nil
}

// kzgVerifyingKey builds gnark's KZG verifying key for the standard generators.
func kzgVerifyingKey(tau2 curve.G2Affine) (vk kzg.VerifyingKey) {
	_, _, g1, g2 := curve.Generators()
	vk.G1 = g1
	vk.G2[0] = g2
	vk.G2[1] = tau2
	vk.Lines[0] = curve.PrecomputeLines(g2)
	vk.Lines[1] = curve.PrecomputeLines(tau2)
	return vk
}

// InsecureDevSRS makes parameters from a τ this process knows. For development only: whoever knows τ
// can forge proofs.
func InsecureDevSRS(domain uint64) (*SRS, error) {
	tau, err := rand.Int(rand.Reader, fr.Modulus())
	if err != nil {
		return nil, err
	}
	if tau.Cmp(big.NewInt(2)) < 0 {
		return nil, errors.New("degenerate τ")
	}
	s, err := kzg.NewSRS(domain+extraPowers, tau)
	if err != nil {
		return nil, err
	}
	return newSRS(s.Pk.G1, s.Vk.G2[1], domain)
}

// decodeG1 decodes compressed points in parallel, each with its curve and subgroup check.
func decodeG1(raw []byte, out []curve.G1Affine) error {
	const size = curve.SizeOfG1AffineCompressed
	if len(raw) != size*len(out) {
		return fmt.Errorf("%d bytes for %d points", len(raw), len(out))
	}
	workers := runtime.GOMAXPROCS(0)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w * len(out) / workers; i < (w+1)*len(out)/workers; i++ {
				n, err := out[i].SetBytes(raw[size*i : size*(i+1)])
				if err == nil && n != size {
					err = errors.New("not in compressed form")
				}
				if err != nil {
					errs[w] = fmt.Errorf("[τ^%d]₁: %w", i+1, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}
