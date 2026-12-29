package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestOpenMatchingDump checks the dump-header guard that prevents a dump produced by a different build
// (the CPU/GPU cross-build that crashed the ICICLE prover) or from a different proving key from being
// read raw: a matching header is accepted with the reader positioned at the raw dump, and any
// non-matching, older-format or headerless dump is rejected so loadProvingKey falls back to the
// compressed ReadFrom.
func TestOpenMatchingDump(t *testing.T) {
	dir := t.TempDir()
	pkPath := filepath.Join(dir, "pk.bin")
	pkA := []byte("placeholder pk bytes, version A (hashed)")
	if err := os.WriteFile(pkPath, pkA, 0o644); err != nil {
		t.Fatal(err)
	}
	dumpPath := pkPath + ".dump"
	body := "RAW-GNARK-DUMP-BYTES"

	writeDumpFile := func(header string) {
		f, err := os.Create(dumpPath)
		if err != nil {
			t.Fatal(err)
		}
		w := bufio.NewWriter(f)
		if _, err := w.WriteString(header + body); err != nil {
			t.Fatal(err)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}

	shaA := pkSHA256(pkPath, "")
	sumA := sha256.Sum256(pkA)
	if shaA != hex.EncodeToString(sumA[:]) {
		t.Fatalf("pkSHA256 = %s, want the file's SHA-256 %x", shaA, sumA)
	}
	if got := pkSHA256(pkPath, "known"); got != "known" {
		t.Fatalf("pkSHA256 with a known hash = %q, want it returned unchanged", got)
	}

	// Matching header (this binary, this pk): accepted, reader at the raw dump.
	writeDumpFile(dumpHeader(shaA))
	r, f, ok := openMatchingDump(dumpPath, pkSHA256(pkPath, ""))
	if !ok {
		t.Fatal("dump with a matching header was rejected")
	}
	got, err := io.ReadAll(r)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != body {
		t.Fatalf("reader not positioned at the raw dump: got %q, want %q", got, body)
	}

	// A header from a different build/arch/gnark (e.g. CPU dump on the GPU prover): rejected.
	writeDumpFile(dumpFormatTag + " backend=other goarch=zzz gnark=v0.0.0 pksha256=" + shaA + "\n")
	if _, _, ok := openMatchingDump(dumpPath, shaA); ok {
		t.Fatal("cross-build dump was accepted; it must be rejected so prove falls back to ReadFrom")
	}

	// An old, headerless (raw gnark) dump: rejected.
	writeDumpFile("")
	if _, _, ok := openMatchingDump(dumpPath, shaA); ok {
		t.Fatal("headerless dump was accepted; it must be rejected")
	}

	// A dump1 header of this build and this pk's size: rejected (dump1 named the pk by size only).
	writeDumpFile(fmt.Sprintf("risc0-groth16bls-dump1 backend=%s goarch=%s gnark=%s pksize=%d\n",
		proverBackend, runtime.GOARCH, gnarkVersion(), len(pkA)))
	if _, _, ok := openMatchingDump(dumpPath, shaA); ok {
		t.Fatal("dump1 dump was accepted; it must be rejected")
	}

	// The gap dump1 left: another pk of the SAME size (same circuit, another setup). Rejected.
	writeDumpFile(dumpHeader(shaA))
	pkB := []byte("placeholder pk bytes, version B (hashed)")
	if len(pkB) != len(pkA) {
		t.Fatalf("test setup: pk B must have pk A's size (%d vs %d)", len(pkB), len(pkA))
	}
	if err := os.WriteFile(pkPath, pkB, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := openMatchingDump(dumpPath, pkSHA256(pkPath, "")); ok {
		t.Fatal("dump for a different pk of the same size was accepted; it must be rejected")
	}

	// A pk of a different length: rejected too.
	if err := os.WriteFile(pkPath, []byte("a different pk of a different length entirely"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := openMatchingDump(dumpPath, pkSHA256(pkPath, "")); ok {
		t.Fatal("dump for a changed pk was accepted; it must be rejected")
	}
}
