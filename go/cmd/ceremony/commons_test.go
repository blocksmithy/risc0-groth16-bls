package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	mpcsetup "github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
)

// smallCommons runs phase 1 for N = 8 with two contributions and the beacon, as phase1-seal does.
func smallCommons(t *testing.T) mpcsetup.SrsCommons {
	t.Helper()
	const n = 8
	var a, b mpcsetup.Phase1
	a.Initialize(n)
	a.Contribute()
	var buf bytes.Buffer
	if _, err := a.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ReadFrom(bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatal(err)
	}
	b.Contribute()
	c, err := mpcsetup.VerifyPhase1(n, []byte("beacon"), &a, &b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func writeCommons(t *testing.T, c *mpcsetup.SrsCommons) (string, string) {
	t.Helper()
	var buf bytes.Buffer
	if _, err := c.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	return writeRaw(t, buf.Bytes())
}

func writeRaw(t *testing.T, b []byte) (string, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "commons.bin")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return p, hex.EncodeToString(sum[:])
}

func TestReadCommonsAcceptsASealedPhase1(t *testing.T) {
	c := smallCommons(t)
	path, sha := writeCommons(t, &c)
	st, _ := os.Stat(path)
	if uint64(st.Size()) != commonsFileSize(8) {
		t.Fatalf("file is %d bytes, commonsFileSize(8) = %d", st.Size(), commonsFileSize(8))
	}
	got, gotSHA, err := readCommons(path, sha, false)
	if err != nil {
		t.Fatal(err)
	}
	if gotSHA != sha || len(got.G2.Tau) != 8 || !got.G2.Beta.Equal(&c.G2.Beta) {
		t.Fatal("the commons read back differ")
	}
	// The small file is not the Filecoin one.
	if _, _, err := readCommons(path, sha, true); err == nil || !strings.Contains(err.Error(), "Filecoin") {
		t.Fatalf("filecoin check: %v", err)
	}
	if _, _, err := readCommons(path, filecoinCommonsSHA256, false); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("pin: %v", err)
	}
	for _, bad := range []string{"", "00", strings.ToUpper(sha)} {
		if _, _, err := readCommons(path, bad, false); err == nil {
			t.Errorf("expected sha %q accepted", bad)
		}
	}
}

// TestReadCommonsRefusesInconsistentParameters: each kind of inconsistency is found by the pairing
// checks. Each case pins the hash of the changed file, and the refusal comes from the checks.
func TestReadCommonsRefusesInconsistentParameters(t *testing.T) {
	_, _, g1, g2 := curve.Generators()
	cases := map[string]func(c *mpcsetup.SrsCommons){
		"G1 power out of sequence": func(c *mpcsetup.SrsCommons) { c.G1.Tau[3] = c.G1.Tau[4] },
		"last G1 power":            func(c *mpcsetup.SrsCommons) { c.G1.Tau[len(c.G1.Tau)-1] = g1 },
		"G2 power":                 func(c *mpcsetup.SrsCommons) { c.G2.Tau[2] = g2 },
		"alpha tau":                func(c *mpcsetup.SrsCommons) { c.G1.AlphaTau[1] = c.G1.AlphaTau[2] },
		"beta tau":                 func(c *mpcsetup.SrsCommons) { c.G1.BetaTau[5] = g1 },
		"beta in G2":               func(c *mpcsetup.SrsCommons) { c.G2.Beta = c.G2.Tau[1] },
		"alpha and beta swapped": func(c *mpcsetup.SrsCommons) {
			c.G1.AlphaTau, c.G1.BetaTau = c.G1.BetaTau, c.G1.AlphaTau
		},
		"tau zero": func(c *mpcsetup.SrsCommons) {
			for i := 1; i < len(c.G1.Tau); i++ {
				c.G1.Tau[i].SetInfinity()
			}
			for i := 1; i < len(c.G2.Tau); i++ {
				c.G2.Tau[i].SetInfinity()
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := smallCommons(t)
			mutate(&c)
			path, sha := writeCommons(t, &c)
			if _, _, err := readCommons(path, sha, false); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// TestReadCommonsRefusesBadFiles: a hostile size, a truncated or longer file, and a point that is not
// in the subgroup.
func TestReadCommonsRefusesBadFiles(t *testing.T) {
	c := smallCommons(t)
	var buf bytes.Buffer
	if _, err := c.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	good := buf.Bytes()

	huge := bytes.Clone(good)
	binary.BigEndian.PutUint64(huge, 1<<40)
	notPow2 := bytes.Clone(good)
	binary.BigEndian.PutUint64(notPow2, 6)
	other := bytes.Clone(good)
	binary.BigEndian.PutUint64(other, 4) // a valid size, but not this file's length
	for name, b := range map[string][]byte{
		"huge N":       huge,
		"N not 2^k":    notPow2,
		"N mismatch":   other,
		"truncated":    good[:len(good)-1],
		"trailing":     append(bytes.Clone(good), 0),
		"header only":  good[:8],
		"empty":        nil,
		"not in group": notInSubgroup(t, good),
	} {
		t.Run(name, func(t *testing.T) {
			path, sha := writeRaw(t, b)
			if _, _, err := readCommons(path, sha, false); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// notInSubgroup replaces [τ¹]₁ with a point on the curve outside the prime-order subgroup.
func notInSubgroup(t *testing.T, good []byte) []byte {
	t.Helper()
	var p curve.G1Affine
	var x curve.G1Affine
	for i := uint64(1); ; i++ {
		x.X.SetUint64(i)
		var y2 = x.X
		y2.Square(&y2).Mul(&y2, &x.X)
		var b4 = y2
		b4.SetUint64(4)
		y2.Add(&y2, &b4)
		if y2.Legendre() != 1 {
			continue
		}
		x.Y.Sqrt(&y2)
		if x.IsOnCurve() && !x.IsInSubGroup() {
			p = x
			break
		}
	}
	b := bytes.Clone(good)
	enc := p.Bytes()
	copy(b[8+curve.SizeOfG2AffineCompressed:], enc[:])
	return b
}
