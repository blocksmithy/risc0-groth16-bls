package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark/backend/groth16"

	"github.com/blocksmithy/risc0-groth16-bls/go/plonkbls"
	"github.com/blocksmithy/risc0-groth16-bls/go/serialize"
)

// Known answers. The claim digests are the ones RISC Zero printed when it made the seals (the base
// seal testdata/identity_bls/seal.bin and the fixture with a 200-byte journal). The Groth16 files are
// an INSECURE dev key of the receipt circuit and a proof of the base seal under it; the PLONK proofs
// are under the pinned key.
const (
	baseClaim       = "f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f7"
	journal200Claim = "ce35ff6196188b60dbad8f924329910775c4d052734f80748987c343321206c0"
	controlRootHex  = "361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775"
	controlIDHex    = "b182a24d3d021653422be786870772450d060df2b675058b20e126da17144350"
)

var (
	g16Dir      = filepath.Join("..", "..", "..", "rust", "groth16-bls-verify", "testdata")
	plonkDir    = filepath.Join("..", "..", "..", "rust", "plonk-bls-verify", "testdata")
	ceremonyDir = filepath.Join("..", "..", "keys", "small-ceremony-2026-12")
)

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustDigest(t *testing.T, s string) [32]byte {
	t.Helper()
	d, err := parseDigest(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestStatementConstants: the statement built from the circuit package's constants carries the
// v3.2.0 digests as RISC Zero prints them.
func TestStatementConstants(t *testing.T) {
	st := risc0V320(mustDigest(t, baseClaim))
	if got := st.ControlRoot; got != mustDigest(t, controlRootHex) {
		t.Errorf("control_root %x", got)
	}
	if got := st.ControlID; got != mustDigest(t, controlIDHex) {
		t.Errorf("control_id %x", got)
	}
	var out bytes.Buffer
	st.print(&out)
	for _, want := range []string{controlRootHex, baseClaim, controlIDHex} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("printed statement lacks %s:\n%s", want, out.String())
		}
	}
}

// TestStatementMatchesProverFiles: the five inputs computed from RISC Zero's digests are byte for byte
// the public.portable.bin files the prover wrote for the two seals.
func TestStatementMatchesProverFiles(t *testing.T) {
	for _, c := range []struct{ claim, file string }{
		{baseClaim, filepath.Join(g16Dir, "public.portable.bin")},
		{baseClaim, filepath.Join(plonkDir, "public.portable.bin")},
		{journal200Claim, filepath.Join(plonkDir, "journal-200.public.portable.bin")},
	} {
		in, err := risc0V320(mustDigest(t, c.claim)).publicInputs()
		if err != nil {
			t.Fatal(err)
		}
		file := mustRead(t, c.file)
		if !bytes.Equal(portablePublic(in), file) {
			t.Errorf("%s: computed inputs differ from the file", c.file)
		}
		got, err := decodePublicFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := comparePublic(got, in); err != nil {
			t.Errorf("%s: %v", c.file, err)
		}
	}
}

// TestComparePublicNamesTheInput: every changed input is reported by its name.
func TestComparePublicNamesTheInput(t *testing.T) {
	in, err := risc0V320(mustDigest(t, baseClaim)).publicInputs()
	if err != nil {
		t.Fatal(err)
	}
	for i := range in {
		got, _ := decodePublicFile(portablePublic(in))
		got[i].SetUint64(7)
		err := comparePublic(got, in)
		if err == nil || !strings.Contains(err.Error(), publicNames[i]) {
			t.Errorf("input %d: %v", i, err)
		}
	}
	got, _ := decodePublicFile(portablePublic(in))
	if err := comparePublic(got[:4], in); err == nil {
		t.Error("four inputs accepted")
	}
}

func TestParseDigest(t *testing.T) {
	if d := mustDigest(t, strings.ToUpper(baseClaim)); d != mustDigest(t, baseClaim) {
		t.Error("upper-case hex reads differently")
	}
	for _, bad := range []string{"", baseClaim[:62], baseClaim + "00", "0x" + baseClaim[2:], "zz" + baseClaim[2:]} {
		if _, err := parseDigest(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestVerifyStatementGroth16: the dev proof verifies for its own statement and for no claim digest
// that differs in one bit.
func TestVerifyStatementGroth16(t *testing.T) {
	vk, err := serialize.DecodePortableVK(mustRead(t, filepath.Join(g16Dir, "vk.portable.bin")))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := serialize.DecodePortableProof(mustRead(t, filepath.Join(g16Dir, "proof.portable.bin")))
	if err != nil {
		t.Fatal(err)
	}
	check := func(claim [32]byte) error {
		in, err := risc0V320(claim).publicInputs()
		if err != nil {
			return err
		}
		w, err := witnessOf(in)
		if err != nil {
			return err
		}
		return groth16.Verify(proof, vk, w)
	}
	claim := mustDigest(t, baseClaim)
	if err := check(claim); err != nil {
		t.Fatalf("the real statement is refused: %v", err)
	}
	for _, bit := range []int{0, 7, 127, 128, 255} {
		bad := claim
		bad[bit/8] ^= 1 << (bit % 8)
		if check(bad) == nil {
			t.Errorf("claim digest with bit %d flipped accepted", bit)
		}
	}
}

// TestVerifyStatementPlonk: both real PLONK proofs verify under the pinned key for their own
// statements and not for each other's.
func TestVerifyStatementPlonk(t *testing.T) {
	_, pinned, err := plonkbls.Pinned()
	if err != nil {
		t.Fatal(err)
	}
	vk, err := plonkbls.PortableVK(pinned)
	if err != nil {
		t.Fatal(err)
	}
	proofs := map[string][]byte{
		baseClaim:       mustRead(t, filepath.Join(plonkDir, "proof.portable.bin")),
		journal200Claim: mustRead(t, filepath.Join(plonkDir, "journal-200.proof.portable.bin")),
	}
	for proofClaim, proof := range proofs {
		for claim := range proofs {
			in, err := risc0V320(mustDigest(t, claim)).publicInputs()
			if err != nil {
				t.Fatal(err)
			}
			err = plonkbls.Verify(vk, proof, portablePublic(in))
			if (err == nil) != (claim == proofClaim) {
				t.Errorf("proof of %s, statement %s: %v", proofClaim[:8], claim[:8], err)
			}
		}
	}
}

// TestCheckKeyFile: the dev marker and the revoked key-sets are refused without --dev.
func TestCheckKeyFile(t *testing.T) {
	dir := t.TempDir()
	vkData := mustRead(t, filepath.Join(g16Dir, "vk.portable.bin"))
	path := filepath.Join(dir, serialize.VKFile)
	if err := os.WriteFile(path, vkData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkKeyFile(path, vkData, false); err != nil {
		t.Fatalf("plain key refused: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, devMarker), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkKeyFile(path, vkData, false); !errors.Is(err, errDevKey) {
		t.Fatalf("key next to the dev marker: %v", err)
	}
	if err := checkKeyFile(path, vkData, true); err != nil {
		t.Fatalf("--dev: %v", err)
	}
	for _, f := range []string{"vk.bin", "vk.portable.bin"} {
		p := filepath.Join(ceremonyDir, f)
		data := mustRead(t, p)
		if err := checkKeyFile(p, data, false); err == nil || !strings.Contains(err.Error(), "revoked") {
			t.Errorf("revoked key %s: %v", f, err)
		}
		if err := checkKeyFile(p, data, true); err != nil {
			t.Errorf("revoked key %s with --dev: %v", f, err)
		}
	}
}

// ---- the command itself, run as a child process (die exits) ----

const cliEnv = "GROTH16BLS_TEST_CLI_ARGS"

// TestCLIHelper runs main with the arguments in $GROTH16BLS_TEST_CLI_ARGS when the test binary is
// started by runCLI; it is skipped in a normal test run.
func TestCLIHelper(t *testing.T) {
	args := os.Getenv(cliEnv)
	if args == "" {
		t.Skip("the child process of runCLI; not a test of its own")
	}
	os.Args = append([]string{"groth16bls"}, strings.Split(args, "\x1f")...)
	main()
	os.Exit(0)
}

func runCLI(t *testing.T, args ...string) (string, bool) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCLIHelper$")
	cmd.Env = append(os.Environ(), cliEnv+"="+strings.Join(args, "\x1f"))
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return string(out), err == nil
}

func TestVerifyCommand(t *testing.T) {
	vk := filepath.Join(g16Dir, "vk.portable.bin")
	proof := filepath.Join(g16Dir, "proof.portable.bin")
	public := filepath.Join(g16Dir, "public.portable.bin")
	tmp := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	flipped := []byte(baseClaim)
	flipped[63] ^= 1 // ...f7 -> ...f6

	// A 196-byte proof whose commitment count asks for 2^32-1 points.
	hostile := make([]byte, 196)
	binary.BigEndian.PutUint32(hostile[192:], 0xffffffff)
	gp, err := serialize.DecodePortableProof(mustRead(t, proof))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := gp.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	gnarkProof := buf.Bytes()
	hostileGnark := bytes.Clone(gnarkProof)
	binary.BigEndian.PutUint32(hostileGnark[192:], 0xffffffff)

	cases := []struct {
		name string
		args []string
		ok   bool
		want string
	}{
		{"accepts", []string{"verify", "--claim-digest", baseClaim, "--vk", vk, "--proof", proof}, true,
			"OK: the Groth16 proof proves this statement"},
		{"accepts with public", []string{"verify", "--claim-digest", baseClaim, "--vk", vk, "--proof", proof, "--public", public}, true,
			"holds the statement's five public inputs"},
		{"accepts gnark proof", []string{"verify", "--claim-digest", baseClaim, "--vk", vk, "--proof", write("proof.bin", gnarkProof)}, true,
			"OK"},
		{"prints statement", []string{"verify", "--claim-digest", baseClaim, "--vk", vk, "--proof", proof}, true,
			controlIDHex},
		{"wrong claim", []string{"verify", "--claim-digest", string(flipped), "--vk", vk, "--proof", proof}, false,
			"VERIFY FAILED"},
		{"public of another claim", []string{"verify", "--claim-digest", string(flipped), "--vk", vk, "--proof", proof, "--public", public}, false,
			"claim_digest_high"},
		{"claim required", []string{"verify", "--vk", vk, "--proof", proof}, false, "--claim-digest"},
		{"no active key-set", []string{"verify", "--claim-digest", baseClaim, "--proof", proof}, false, "pass --vk"},
		{"revoked key-set by name", []string{"verify", "--claim-digest", baseClaim, "--key", "small-ceremony-2026-12", "--proof", proof}, false,
			"revoked"},
		{"revoked key file", []string{"verify", "--claim-digest", baseClaim, "--vk", filepath.Join(ceremonyDir, "vk.bin"), "--proof", proof}, false,
			"revoked"},
		{"hostile short proof", []string{"verify", "--claim-digest", baseClaim, "--vk", vk, "--proof", write("hostile.bin", hostile)}, false,
			"this circuit's proofs are"},
		{"hostile count", []string{"verify", "--claim-digest", baseClaim, "--vk", vk, "--proof", write("hostile-count.bin", hostileGnark)}, false,
			"gnark proof"},
		{"trailing byte", []string{"verify", "--claim-digest", baseClaim, "--vk", vk, "--proof", write("long.bin", append(mustRead(t, proof), 0))}, false,
			"larger than"},
		{"plonk accepts", []string{"verify", "--format", "plonk", "--claim-digest", baseClaim,
			"--proof", filepath.Join(plonkDir, "proof.portable.bin"), "--public", filepath.Join(plonkDir, "public.portable.bin")}, true,
			"OK: the PLONK proof proves this statement"},
		{"plonk wrong claim", []string{"verify", "--format", "plonk", "--claim-digest", journal200Claim,
			"--proof", filepath.Join(plonkDir, "proof.portable.bin")}, false, "VERIFY FAILED"},
		{"plonk public of another claim", []string{"verify", "--format", "plonk", "--claim-digest", journal200Claim,
			"--proof", filepath.Join(plonkDir, "proof.portable.bin"), "--public", filepath.Join(plonkDir, "public.portable.bin")}, false,
			"claim_digest_low"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, ok := runCLI(t, c.args...)
			if ok != c.ok || !strings.Contains(out, c.want) {
				t.Errorf("ok=%v (want %v), output lacks %q:\n%s", ok, c.ok, c.want, out)
			}
		})
	}

	// A key next to the dev marker needs --dev.
	devDir := t.TempDir()
	devVK := filepath.Join(devDir, serialize.VKFile)
	if err := os.WriteFile(devVK, mustRead(t, vk), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devDir, devMarker), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, ok := runCLI(t, "verify", "--claim-digest", baseClaim, "--vk", devVK, "--proof", proof); ok || !strings.Contains(out, devMarker) {
		t.Errorf("dev key accepted without --dev:\n%s", out)
	}
	if out, ok := runCLI(t, "verify", "--dev", "--claim-digest", baseClaim, "--vk", devVK, "--proof", proof); !ok {
		t.Errorf("dev key refused with --dev:\n%s", out)
	}
}
