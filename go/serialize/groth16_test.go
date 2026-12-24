package serialize

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
)

// Known-answer files: the insecure dev key of the receipt circuit with a proof of the committed seal
// (rust/groth16-bls-verify/testdata), and a revoked ceremony key in both encodings (go/keys).
var (
	devDir      = filepath.Join("..", "..", "rust", "groth16-bls-verify", "testdata")
	ceremonyDir = filepath.Join("..", "keys", "small-ceremony-2026-12")
)

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func publicWitness(t *testing.T, portable []byte) witness.Witness {
	t.Helper()
	v, err := DecodePortablePublic(portable)
	if err != nil {
		t.Fatal(err)
	}
	w, err := witness.New(ecc.BLS12_381.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	c := make(chan any, len(v))
	for i := range v {
		c <- v[i]
	}
	close(c)
	if err := w.Fill(len(v), 0, c); err != nil {
		t.Fatal(err)
	}
	return w
}

// gnarkPublic is the public.bin form of a portable public file: the same scalars after gnark's
// 12-byte header instead of the portable 8-byte one.
func gnarkPublic(t *testing.T, portable []byte) []byte {
	t.Helper()
	w := publicWitness(t, portable)
	b, err := w.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestGroth16DecodersOnRealFiles: the committed files decode, re-encode to the same bytes, have the
// sizes the CLI expects, and the dev proof verifies with gnark from the decoded values.
func TestGroth16DecodersOnRealFiles(t *testing.T) {
	vkBytes := readTestFile(t, filepath.Join(devDir, "vk.portable.bin"))
	proofBytes := readTestFile(t, filepath.Join(devDir, "proof.portable.bin"))
	pubBytes := readTestFile(t, filepath.Join(devDir, "public.portable.bin"))
	if len(vkBytes) != PortableVKSize || len(proofBytes) != PortableProofSize || len(pubBytes) != PortablePublicSize {
		t.Fatalf("sizes %d/%d/%d", len(vkBytes), len(proofBytes), len(pubBytes))
	}

	vk, err := DecodePortableVK(vkBytes)
	if err != nil {
		t.Fatal(err)
	}
	var again bytes.Buffer
	if err := EncodePortableVK(&again, vk); err != nil || !bytes.Equal(again.Bytes(), vkBytes) {
		t.Fatalf("portable vk does not round-trip (%v)", err)
	}
	proof, err := DecodePortableProof(proofBytes)
	if err != nil {
		t.Fatal(err)
	}
	again.Reset()
	if err := EncodePortableProof(&again, proof); err != nil || !bytes.Equal(again.Bytes(), proofBytes) {
		t.Fatalf("portable proof does not round-trip (%v)", err)
	}
	pub := publicWitness(t, pubBytes)
	if err := groth16.Verify(proof, vk, pub); err != nil {
		t.Fatalf("dev proof does not verify after decoding: %v", err)
	}

	// The same proof in gnark's encoding.
	again.Reset()
	if _, err := proof.WriteTo(&again); err != nil {
		t.Fatal(err)
	}
	gnarkProof := again.Bytes()
	if len(gnarkProof) != GnarkProofSize {
		t.Fatalf("gnark proof is %d bytes, want %d", len(gnarkProof), GnarkProofSize)
	}
	proof2, err := DecodeGnarkProof(gnarkProof)
	if err != nil {
		t.Fatal(err)
	}
	if err := groth16.Verify(proof2, vk, pub); err != nil {
		t.Fatalf("gnark-encoded proof does not verify after decoding: %v", err)
	}

	// The same public inputs in gnark's encoding.
	gp := gnarkPublic(t, pubBytes)
	if len(gp) != GnarkPublicSize {
		t.Fatalf("gnark public is %d bytes, want %d", len(gp), GnarkPublicSize)
	}
	a, err := DecodeGnarkPublic(gp)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := DecodePortablePublic(pubBytes)
	if !a.Equal(b) {
		t.Fatal("gnark and portable public files decode to different scalars")
	}

	// A ceremony key in both encodings: the gnark file decodes to the key of the portable file.
	cvk := readTestFile(t, filepath.Join(ceremonyDir, "vk.bin"))
	cport := readTestFile(t, filepath.Join(ceremonyDir, "vk.portable.bin"))
	if len(cvk) != GnarkVKSize {
		t.Fatalf("vk.bin is %d bytes, want %d", len(cvk), GnarkVKSize)
	}
	gvk, err := DecodeGnarkVK(cvk)
	if err != nil {
		t.Fatal(err)
	}
	again.Reset()
	if err := EncodePortableVK(&again, gvk); err != nil || !bytes.Equal(again.Bytes(), cport) {
		t.Fatalf("vk.bin does not give the committed vk.portable.bin (%v)", err)
	}
}

// TestGroth16DecodersRefuseHostileInput: counts of 2^32-1, every shorter input, one trailing byte and
// a point in uncompressed form are errors, not allocations or panics.
func TestGroth16DecodersRefuseHostileInput(t *testing.T) {
	vkBytes := readTestFile(t, filepath.Join(devDir, "vk.portable.bin"))
	proofBytes := readTestFile(t, filepath.Join(devDir, "proof.portable.bin"))
	pubBytes := readTestFile(t, filepath.Join(devDir, "public.portable.bin"))
	gvk := readTestFile(t, filepath.Join(ceremonyDir, "vk.bin"))
	proof, err := DecodePortableProof(proofBytes)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := proof.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	gproof := buf.Bytes()
	gpub := gnarkPublic(t, pubBytes)

	decoders := []struct {
		name   string
		data   []byte
		decode func([]byte) error
		counts []int // offsets of u32 counts
	}{
		{"portable vk", vkBytes, func(b []byte) error { _, err := DecodePortableVK(b); return err },
			[]int{48 + 3*96, 48 + 3*96 + 4 + 7*48, PortableVKSize - 4}},
		{"portable proof", proofBytes, func(b []byte) error { _, err := DecodePortableProof(b); return err },
			[]int{48 + 96 + 48}},
		{"portable public", pubBytes, func(b []byte) error { _, err := DecodePortablePublic(b); return err },
			[]int{0, 4}},
		{"gnark vk", gvk, func(b []byte) error { _, err := DecodeGnarkVK(b); return err },
			[]int{3*48 + 3*96, 3*48 + 3*96 + 4 + 7*48, 3*48 + 3*96 + 4 + 7*48 + 4, 3*48 + 3*96 + 4 + 7*48 + 8}},
		{"gnark proof", gproof, func(b []byte) error { _, err := DecodeGnarkProof(b); return err },
			[]int{48 + 96 + 48}},
		{"gnark public", gpub, func(b []byte) error { _, err := DecodeGnarkPublic(b); return err },
			[]int{0, 4, 8}},
	}
	for _, d := range decoders {
		if err := d.decode(d.data); err != nil {
			t.Fatalf("%s: the valid file is refused: %v", d.name, err)
		}
		for _, at := range d.counts {
			bad := bytes.Clone(d.data)
			binary.BigEndian.PutUint32(bad[at:], 0xffffffff)
			if err := d.decode(bad); err == nil {
				t.Errorf("%s: count 2^32-1 at %d accepted", d.name, at)
			}
		}
		for n := range len(d.data) {
			if err := d.decode(d.data[:n]); err == nil {
				t.Errorf("%s: cut to %d bytes accepted", d.name, n)
			}
		}
		if err := d.decode(append(bytes.Clone(d.data), 0)); err == nil {
			t.Errorf("%s: a trailing byte is accepted", d.name)
		}
	}

	// The A point written uncompressed (gnark's reader would accept it and read 96 bytes).
	raw := proof.Ar.RawBytes()
	bad := append(raw[:], gproof[48:]...)
	if _, err := DecodeGnarkProof(bad); err == nil {
		t.Error("gnark proof with an uncompressed point accepted")
	}
}

// withIdentity returns data with the compressed point of size n at offset at replaced by the
// identity (compression and infinity flags, all else zero).
func withIdentity(data []byte, at, n int) []byte {
	b := bytes.Clone(data)
	clear(b[at : at+n])
	b[at] = 0xc0
	return b
}

// TestKeyDecodersRefuseDegeneratePoints: a verifying-key point at the identity, or a commitment
// key with GSigmaNeg = ±G, is refused by both Groth16 decoders; the PLONK decoder refuses S1..S3,
// Qcp and [τ]₂ at the identity and [τ]₂ = ±[1]₂, and accepts a gate selector at the identity.
func TestKeyDecodersRefuseDegeneratePoints(t *testing.T) {
	vkBytes := readTestFile(t, filepath.Join(devDir, "vk.portable.bin"))
	const g, gSigmaNeg = 680, 776 // seven K points, one commitment key
	portable := func(b []byte) error { _, err := DecodePortableVK(b); return err }
	bad := map[string][]byte{
		"G and GSigmaNeg": withIdentity(withIdentity(vkBytes, g, 96), gSigmaNeg, 96),
		"G":               withIdentity(vkBytes, g, 96),
		"GSigmaNeg":       withIdentity(vkBytes, gSigmaNeg, 96),
		"alpha_g1":        withIdentity(vkBytes, 0, 48),
		"beta_g2":         withIdentity(vkBytes, 48, 96),
		"gamma_g2":        withIdentity(vkBytes, 144, 96),
		"delta_g2":        withIdentity(vkBytes, 240, 96),
	}
	for i := range 7 {
		bad[fmt.Sprintf("K[%d]", i)] = withIdentity(vkBytes, 340+48*i, 48)
	}
	same := bytes.Clone(vkBytes)
	copy(same[gSigmaNeg:gSigmaNeg+96], vkBytes[g:g+96])
	bad["GSigmaNeg = G"] = same
	negated := bytes.Clone(same)
	negated[gSigmaNeg] ^= 0x20 // the sign flag of the compressed encoding
	bad["GSigmaNeg = -G"] = negated
	for name, b := range bad {
		if err := portable(b); err == nil {
			t.Errorf("portable vk with %s degenerate accepted", name)
		}
	}

	gvk := readTestFile(t, filepath.Join(ceremonyDir, "vk.bin"))
	// gnark's layout: alpha_g1, beta_g1, beta_g2, gamma_g2, delta_g1, delta_g2.
	for name, at := range map[string]int{"alpha_g1": 0, "beta_g1": 48, "delta_g1": 2*48 + 2*96} {
		if _, err := DecodeGnarkVK(withIdentity(gvk, at, 48)); err == nil {
			t.Errorf("gnark vk with %s at the identity accepted", name)
		}
	}

	pvk := readTestFile(t, filepath.Join("..", "plonkbls", "vk.portable.bin"))
	const s1 = 8 + 8 + 4 + 32 + 32
	const ql, qcp = s1 + 3*48, s1 + 8*48 + 4
	const tau = qcp + 48 + 8
	plonk := func(b []byte) error { _, err := DecodePlonkVK(b); return err }
	if err := plonk(pvk); err != nil {
		t.Fatal(err)
	}
	for _, at := range []int{s1, s1 + 48, s1 + 96, qcp} {
		if err := plonk(withIdentity(pvk, at, 48)); err == nil {
			t.Errorf("plonk vk with the identity at %d accepted", at)
		}
	}
	if err := plonk(withIdentity(pvk, tau, 96)); err == nil {
		t.Error("plonk vk with [tau]_2 at the identity accepted")
	}
	_, _, _, g2 := curve.Generators()
	var neg curve.G2Affine
	neg.Neg(&g2)
	for _, p := range []curve.G2Affine{g2, neg} {
		b := bytes.Clone(pvk)
		enc := p.Bytes()
		copy(b[tau:], enc[:])
		if err := plonk(b); err == nil {
			t.Error("plonk vk with [tau]_2 = ±[1]_2 accepted")
		}
	}
	for i := range 5 {
		if err := plonk(withIdentity(pvk, ql+48*i, 48)); err != nil {
			t.Errorf("plonk vk with gate selector %d at the identity refused: %v", i, err)
		}
	}
}
