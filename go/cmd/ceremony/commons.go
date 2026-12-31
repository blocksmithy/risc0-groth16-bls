package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	cmpc "github.com/consensys/gnark-crypto/ecc/bls12-381/mpcsetup"
	mpcsetup "github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"

	"github.com/blocksmithy/risc0-groth16-bls/go/keys"
	"github.com/blocksmithy/risc0-groth16-bls/go/plonkbls"
)

// filecoinCommonsSHA256 is the SHA-256 of the sealed phase-1 file used for the Groth16 ceremonies
// and for the PLONK key so far (docs/PLONK.md): gnark's SrsCommons of power 23, made from the
// Filecoin powers of tau. Its [τ]₂ is plonkbls.FilecoinTauG2.
const filecoinCommonsSHA256 = "19ad059f0bc70ef0b9d9861bb6fd5d9a1491d8bf6ac285b4d5764ecdb12c169a"

// maxCommonsN bounds the size N of a phase-1 file read here (2^28 powers is a file of 77 GB).
const maxCommonsN = 1 << 28

// commonsFileSize is the length of gnark's compressed SrsCommons encoding for size N:
//
//	u64 N || [β]₂ || [τ¹..τ²ᴺ⁻²]₁ || [τ¹..τᴺ⁻¹]₂ || [βτ⁰..βτᴺ⁻¹]₁ || [ατ⁰..ατᴺ⁻¹]₁
func commonsFileSize(n uint64) uint64 {
	const g1, g2 = curve.SizeOfG1AffineCompressed, curve.SizeOfG2AffineCompressed
	return 8 + g2 + (2*n-2)*g1 + (n-1)*g2 + 2*n*g1
}

// readCommons reads a sealed phase-1 file and checks it before phase 2 uses it:
//
//   - the size N in the header is a power of two and the file has the length of the
//     compressed encoding for N, so the decoder allocates no more than the file holds;
//   - every point is on the curve and in its subgroup (gnark's decoder checks this by default) and
//     the decoder consumes the whole file;
//   - the file's SHA-256 is wantSHA, computed over the bytes the decoder read;
//   - [τⁱ]₁, [τⁱ]₂, [ατⁱ]₁ and [βτⁱ]₁ are geometric sequences with one common ratio τ (pairing
//     checks, SameRatioMany), with τ, α and β not zero;
//   - [β]₁ = [βτ⁰]₁ and [β]₂ have the same discrete logarithm (one more pairing check);
//   - with filecoinTau, [τ]₂ is the Filecoin value plonkbls.FilecoinTauG2.
//
// It returns the commons and the file's SHA-256.
func readCommons(path, wantSHA string, filecoinTau bool) (*mpcsetup.SrsCommons, string, error) {
	if !keys.IsSHA256Hex(wantSHA) {
		return nil, "", fmt.Errorf("the expected sha256 %q is not 64 lowercase hex digits", wantSHA)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, "", err
	}
	var head [8]byte
	if _, err := io.ReadFull(f, head[:]); err != nil {
		return nil, "", fmt.Errorf("read header: %w", err)
	}
	n := binary.BigEndian.Uint64(head[:])
	if n < 2 || n > maxCommonsN || n&(n-1) != 0 {
		return nil, "", fmt.Errorf("not a phase-1 file: size N = %d", n)
	}
	if want := commonsFileSize(n); uint64(st.Size()) != want {
		return nil, "", fmt.Errorf("a phase-1 file of size N = %d is %d bytes, %s has %d", n, want, path, st.Size())
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, "", err
	}

	h := sha256.New()
	var c mpcsetup.SrsCommons
	read, err := c.ReadFrom(io.TeeReader(f, h))
	if err != nil {
		return nil, "", fmt.Errorf("decode: %w", err)
	}
	if rest, err := io.Copy(h, f); err != nil || rest != 0 || uint64(read) != uint64(st.Size()) {
		return nil, "", fmt.Errorf("the decoder read %d of %d bytes", read, st.Size())
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != wantSHA {
		return nil, got, fmt.Errorf("%s has sha256 %s, expected %s (pass --commons-sha256 to accept another phase-1 file)",
			path, got, wantSHA)
	}
	if err := checkCommons(&c); err != nil {
		return nil, got, err
	}
	if filecoinTau {
		tau2 := c.G2.Tau[1].Bytes()
		if hex.EncodeToString(tau2[:]) != plonkbls.FilecoinTauG2 {
			return nil, got, errors.New("[τ]₂ is not the Filecoin value")
		}
	}
	return &c, got, nil
}

// checkCommons checks the algebraic relations of a decoded SrsCommons (see readCommons).
func checkCommons(c *mpcsetup.SrsCommons) error {
	n := len(c.G2.Tau)
	if n < 2 || len(c.G1.Tau) != 2*n-1 || len(c.G1.AlphaTau) != n || len(c.G1.BetaTau) != n {
		return fmt.Errorf("vector lengths %d/%d/%d/%d", len(c.G1.Tau), n, len(c.G1.AlphaTau), len(c.G1.BetaTau))
	}
	_, _, g1, g2 := curve.Generators()
	if !c.G1.Tau[0].Equal(&g1) || !c.G2.Tau[0].Equal(&g2) {
		return errors.New("the first powers are not the generators")
	}
	if c.G2.Tau[1].IsInfinity() || c.G1.AlphaTau[0].IsInfinity() || c.G1.BetaTau[0].IsInfinity() || c.G2.Beta.IsInfinity() {
		return errors.New("τ, α or β is zero")
	}
	if err := cmpc.SameRatioMany(c.G1.Tau, c.G2.Tau, c.G1.AlphaTau, c.G1.BetaTau); err != nil {
		return fmt.Errorf("the powers of τ, ατ and βτ are not consistent: %w", err)
	}
	if err := cmpc.SameRatioMany(
		[]curve.G1Affine{g1, c.G1.BetaTau[0]},
		[]curve.G2Affine{g2, c.G2.Beta},
	); err != nil {
		return fmt.Errorf("[β]₁ and [β]₂ do not match: %w", err)
	}
	return nil
}

// loadCommons is readCommons for the commands: it prints the file's SHA-256 and exits on an error.
func loadCommons(path, wantSHA string) *mpcsetup.SrsCommons {
	filecoin := wantSHA == filecoinCommonsSHA256
	c, got, err := readCommons(path, wantSHA, filecoin)
	if got != "" {
		fmt.Fprintf(os.Stderr, "phase-1 commons %s: sha256 %s\n", path, got)
	}
	if err != nil {
		die("phase-1 commons %s: %v", path, err)
	}
	tau2 := c.G2.Tau[1].Bytes()
	if filecoin {
		fmt.Fprintf(os.Stderr, "phase-1 commons checked: N = %d, [τ]₂ is the Filecoin value\n", len(c.G2.Tau))
	} else {
		fmt.Fprintf(os.Stderr, "phase-1 commons checked: N = %d, [τ]₂ = %x (accepted by --commons-sha256, not the Filecoin file)\n",
			len(c.G2.Tau), tau2[:])
	}
	return c
}
