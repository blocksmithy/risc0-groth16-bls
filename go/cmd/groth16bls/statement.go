package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/witness"

	"github.com/blocksmithy/risc0-groth16-bls/go/keys"
	"github.com/blocksmithy/risc0-groth16-bls/go/serialize"
	"github.com/blocksmithy/risc0-groth16-bls/go/stark"
)

// What `verify` checks a proof against. The circuit binds its five public inputs to the seal but
// leaves the control root and the control ID free; a proof by itself does not show which RISC Zero
// version or which program was proven. The verifier computes all five inputs from the
// statement it expects: the risc0 v3.2.0 constants built into this binary, and the claim digest the
// caller passes.

// publicNames are the five public inputs in circuit order (PUBLIC_INPUTS.md).
var publicNames = [nPublic]string{
	"control_root_low", "control_root_high", "claim_digest_low", "claim_digest_high", "control_id",
}

// statement holds three RISC Zero digests, each as the 32 bytes of Digest::as_bytes().
type statement struct {
	ControlRoot, ClaimDigest, ControlID [32]byte
}

// risc0V320 is the statement of a risc0 v3.2.0 identity_bls receipt with the given claim digest:
// ALLOWED_CONTROL_ROOT and BLS_IDENTITY_CONTROL_ID are the values the circuit package holds for
// v3.2.0 (stark.ControlRootSplit, stark.ControlIDFr).
func risc0V320(claim [32]byte) statement {
	low, high := stark.ControlRootSplit()
	var s statement
	putLE(s.ControlRoot[:16], low)
	putLE(s.ControlRoot[16:], high)
	putLE(s.ControlID[:], stark.ControlIDFr())
	s.ClaimDigest = claim
	return s
}

// putLE writes x into b as a little-endian number; x has to fit.
func putLE(b []byte, x *big.Int) {
	be := x.FillBytes(make([]byte, len(b)))
	for i := range b {
		b[i] = be[len(b)-1-i]
	}
}

// splitDigest is risc0's split_digest: the digest bytes read as a little-endian number, cut into the
// low and the high 128 bits.
func splitDigest(d [32]byte) (low, high fr.Element) {
	le := func(b []byte) *big.Int {
		be := make([]byte, len(b))
		for i := range b {
			be[i] = b[len(b)-1-i]
		}
		return new(big.Int).SetBytes(be)
	}
	low.SetBigInt(le(d[:16]))
	high.SetBigInt(le(d[16:]))
	return low, high
}

// publicInputs returns the five public inputs of the statement. control_id is the whole digest read
// as a little-endian number and has to be below r.
func (s statement) publicInputs() ([nPublic]fr.Element, error) {
	var out [nPublic]fr.Element
	out[0], out[1] = splitDigest(s.ControlRoot)
	out[2], out[3] = splitDigest(s.ClaimDigest)
	var be [32]byte
	for i := range be {
		be[i] = s.ControlID[31-i]
	}
	if err := out[4].SetBytesCanonical(be[:]); err != nil {
		return out, fmt.Errorf("control_id is not below the scalar field order: %w", err)
	}
	return out, nil
}

// print writes the statement in RISC Zero's hex.
func (s statement) print(w io.Writer) {
	fmt.Fprintf(w, "statement (risc0 v3.2.0 identity_bls receipt):\n")
	fmt.Fprintf(w, "  control_root  %x\n", s.ControlRoot)
	fmt.Fprintf(w, "  claim_digest  %x\n", s.ClaimDigest)
	fmt.Fprintf(w, "  control_id    %x\n", s.ControlID)
}

// parseDigest reads a digest given as 64 hex digits in the byte order RISC Zero prints
// (Digest::as_bytes, e.g. `{}` of a Digest).
func parseDigest(s string) ([32]byte, error) {
	var d [32]byte
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 64 {
		return d, fmt.Errorf("a digest is 64 hex digits, got %d characters", len(s))
	}
	if _, err := hex.Decode(d[:], []byte(s)); err != nil {
		return d, fmt.Errorf("not a hex digest: %w", err)
	}
	return d, nil
}

// witnessOf is the gnark public witness holding the five inputs.
func witnessOf(in [nPublic]fr.Element) (witness.Witness, error) {
	w, err := witness.New(ecc.BLS12_381.ScalarField())
	if err != nil {
		return nil, err
	}
	c := make(chan any, nPublic)
	for i := range in {
		c <- in[i]
	}
	close(c)
	if err := w.Fill(nPublic, 0, c); err != nil {
		return nil, err
	}
	return w, nil
}

// portablePublic is the public.portable.bin encoding of the five inputs.
func portablePublic(in [nPublic]fr.Element) []byte {
	b := binary.BigEndian.AppendUint32(nil, nPublic)
	b = binary.BigEndian.AppendUint32(b, serialize.NLimbsPerScalarNative)
	for i := range in {
		v := in[i].Bytes()
		b = append(b, v[:]...)
	}
	return b
}

// decodePublicFile reads the five inputs from a public.portable.bin or a gnark public.bin.
func decodePublicFile(data []byte) (fr.Vector, error) {
	switch len(data) {
	case serialize.PortablePublicSize:
		return serialize.DecodePortablePublic(data)
	case serialize.GnarkPublicSize:
		return serialize.DecodeGnarkPublic(data)
	}
	return nil, fmt.Errorf("%d bytes; the five public inputs are %d bytes (public.portable.bin) or %d (gnark public.bin)",
		len(data), serialize.PortablePublicSize, serialize.GnarkPublicSize)
}

// comparePublic returns an error naming the first input of got that differs from want.
func comparePublic(got fr.Vector, want [nPublic]fr.Element) error {
	if len(got) != nPublic {
		return fmt.Errorf("the file holds %d public inputs, the circuit has %d", len(got), nPublic)
	}
	for i := range want {
		if !got[i].Equal(&want[i]) {
			g, w := got[i].Bytes(), want[i].Bytes()
			return fmt.Errorf("public input %d (%s) differs from the statement:\n  file      %x\n  statement %x",
				i, publicNames[i], g, w)
		}
	}
	return nil
}

// readBounded reads a file of at most max bytes without reading more than max+1 of it.
func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes, the largest file of this kind", path, max)
	}
	return b, nil
}

// errDevKey is returned for a key that comes from a directory marked as holding insecure dev keys.
var errDevKey = errors.New("the key's directory holds an " + devMarker + " marker: these are insecure " +
	"dev keys (whoever ran the setup can prove false statements); pass --dev to accept them")

// checkKeyFile refuses, unless dev is set, a verifying key file whose directory carries the dev
// marker (setup --dev writes it next to the keys) or whose hashes are recorded as revoked in the key
// manifest. extra holds further hashes of the same key (its portable encoding).
func checkKeyFile(path string, data []byte, dev bool, extra ...string) error {
	if dev {
		return nil
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), devMarker)); err == nil {
		return errDevKey
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("check for the %s marker: %w", devMarker, err)
	}
	return checkNotRevoked(append([]string{sha256Hex(data)}, extra...)...)
}

// checkNotRevoked fails when one of the hashes (vk.bin or vk.portable.bin) belongs to a key-set the
// manifest records as revoked.
func checkNotRevoked(shas ...string) error {
	man, err := keys.Load()
	if err != nil {
		return err
	}
	for _, sha := range shas {
		if names := man.Revoked(sha); len(names) > 0 {
			ks := man.KeySets[names[0]]
			return fmt.Errorf("this verifying key belongs to the revoked key-set %q: %s", names[0], ks.Revoked)
		}
	}
	return nil
}
