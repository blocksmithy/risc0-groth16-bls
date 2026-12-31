// Command groth16bls is the BLS12-381 Groth16 prover for RISC0 identity_bls seals - the gnark
// analogue of rapidsnark in RISC0's BN254 stark2snark path. RISC0's host invokes it as a subprocess
// (ReceiptKind::Groth16Bls): it takes a seal, proves the VerifyReceipt circuit, and writes the proof
// + the 5 public inputs (risc0 schema). It is NOT a standalone product - it is the proving backend.
//
// Subcommands:
//
//	setup --dev          compile + INSECURE dev Setup -> write ccs/pk/vk to the keys dir (+DEV marker)
//	prove --seal s.bin   load keys, prove the seal, write proof.bin + public.bin
//	verify --claim-digest HEX --proof FILE [--vk FILE]
//	                     check the proof against the risc0 v3.2.0 statement with that claim digest
//	circuit-id [--check] print the frozen-circuit fingerprint (sha256 of the R1CS the ceremony keys);
//	                     --check <pin.json> fails on drift.
//
// Proof system: --format groth16 (default) or --format plonk, for setup, prove, verify and circuit-id.
// Both prove the same circuit and the same 5 public inputs. PLONK (plonk.go) needs no ceremony: its
// setup takes public KZG parameters and has to arrive at the key pinned in go/plonkbls.
//
// Keys directory (the "component dir"): --keys flag > $RISC0_GROTH16_BLS_HOME > ~/.risc0/groth16-bls.
// Holds ccs.bin, pk.bin, vk.bin (+ an INSECURE_DEV marker for dev keys).
//
// Dev-mode gating (per the integration contract): a real `prove` (no --dev) fails CLOSED before the
// costly proof - it proves only if the SHA-256 of the canonical portable-v2 encoding of the keys'
// vk.bin equals the pinned ceremony value in $RISC0_GROTH16_BLS_VK_SHA256. It fingerprints the
// actual proving VK (not a standalone, desyncable vk.portable.bin file, and not the absence of a
// marker), and the post-prove self-verify ties pk.bin to that VK - so toxic-waste dev keys cannot
// be used for a production proof.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/logger"
	"github.com/rs/zerolog"

	"github.com/blocksmithy/risc0-groth16-bls/go/keys"
	"github.com/blocksmithy/risc0-groth16-bls/go/serialize"
	"github.com/blocksmithy/risc0-groth16-bls/go/stark"
)

const (
	nQueries  = 50 // full verification (all FRI queries)
	nPublic   = 5  // risc0 5-input schema (control_root_lo/hi, claim_digest_lo/hi, control_id)
	devMarker = "INSECURE_DEV"
	ccsFile   = "ccs.bin"
	pkFile    = "pk.bin"
	vkFile    = "vk.bin"
	// ceremonyVKEnv pins the SHA-256 (hex) of the canonical portable-v2 encoding of the trusted
	// ceremony verifying key. A non-dev prove fails closed unless the keys' vk.bin canonicalizes to
	// this value.
	ceremonyVKEnv = "RISC0_GROTH16_BLS_VK_SHA256"
)

func main() {
	// Silent by default (keeps stdout machine-clean). GROTH16BLS_VERBOSE=1 enables gnark's logger,
	// which surfaces the ICICLE GPU backend's device warm-up ("ICICLE … CUDA device") - the visible
	// evidence that the prove ran on the GPU rather than the CPU fallback.
	if os.Getenv("GROTH16BLS_VERBOSE") == "1" {
		logger.Set(zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr}).With().Timestamp().Logger())
	} else {
		logger.Set(zerolog.Nop())
	}
	if len(os.Args) < 2 {
		usage()
	}
	format, args, err := takeFormat(os.Args[2:])
	if err != nil {
		die("%v", err)
	}
	if format == formatPlonk {
		cmd := plonkCommand(os.Args[1])
		if cmd == nil {
			die("%q has no --format plonk", os.Args[1])
		}
		cmd(args)
		return
	}
	switch os.Args[1] {
	case "setup":
		cmdSetup(args)
	case "prove":
		cmdProve(args)
	case "verify":
		cmdVerify(args)
	case "circuit-id":
		cmdCircuitID(args)
	case "emit-ccs":
		cmdEmitCCS(args)
	case "dump":
		cmdDump(args)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: groth16bls <setup|prove|verify|circuit-id|emit-ccs|dump> [--format groth16|plonk] [flags]")
	os.Exit(2)
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "groth16bls: "+format+"\n", a...)
	os.Exit(1)
}

// keysDir resolves the component dir: --keys flag > $RISC0_GROTH16_BLS_HOME > ~/.risc0/groth16-bls.
func keysDir(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	if e := os.Getenv("RISC0_GROTH16_BLS_HOME"); e != "" {
		return e
	}
	home, err := os.UserHomeDir()
	if err != nil {
		die("cannot resolve home dir for default keys location: %v", err)
	}
	return filepath.Join(home, ".risc0", "groth16-bls")
}

func cmdSetup(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	keys := fs.String("keys", "", "keys/component dir (default: $RISC0_GROTH16_BLS_HOME or ~/.risc0/groth16-bls)")
	dev := fs.Bool("dev", false, "INSECURE dev setup (toxic waste in-memory) - for risc0 dev mode only")
	_ = fs.Parse(args)
	dir := keysDir(*keys)
	if !*dev {
		die("non-dev setup is unsupported: production keys come from the Phase-2 MPC ceremony and must "+
			"be placed in %s (ccs.bin/pk.bin/vk.bin). Use --dev for an insecure dev setup.", dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		die("mkdir keys dir: %v", err)
	}

	t := time.Now()
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, stark.ReceiptTemplate(nQueries))
	if err != nil {
		die("compile: %v", err)
	}
	fmt.Fprintf(os.Stderr, "compiled %d constraints in %s\n", ccs.GetNbConstraints(), time.Since(t).Round(time.Second))

	t = time.Now()
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		die("setup: %v", err)
	}
	fmt.Fprintf(os.Stderr, "INSECURE dev setup done in %s (toxic waste is known - NOT for production)\n", time.Since(t).Round(time.Second))

	writeTo(filepath.Join(dir, ccsFile), ccs)
	writeTo(filepath.Join(dir, pkFile), pk)
	writeTo(filepath.Join(dir, vkFile), vk)
	if _, err := serialize.WritePortableVK(filepath.Join(dir, serialize.VKFile), vk.(*groth16bls.VerifyingKey)); err != nil {
		die("write %s: %v", serialize.VKFile, err)
	}
	if err := os.WriteFile(filepath.Join(dir, devMarker), []byte("insecure dev keys; do not use for production proofs\n"), 0o644); err != nil {
		die("write dev marker: %v", err)
	}
	fmt.Printf("wrote dev keys to %s (ccs/pk/vk + %s + %s)\n", dir, serialize.VKFile, devMarker)
}

func cmdProve(args []string) {
	fs := flag.NewFlagSet("prove", flag.ExitOnError)
	keysDirFlag := fs.String("keys", "", "explicit keys dir (advanced; overrides the built-in manifest)")
	keySet := fs.String("key", "", "manifest key-set to use (default: the active one)")
	seal := fs.String("seal", "", "path to the identity_bls seal.bin")
	out := fs.String("out", ".", "output dir for proof.bin + public.bin")
	dev := fs.Bool("dev", false, "allow INSECURE dev keys (risc0 dev mode)")
	_ = fs.Parse(args)
	if *seal == "" {
		die("--seal is required")
	}

	// Resolve the verifying key (loaded) plus the constraint-system and proving-key paths.
	// Three modes:
	//   default      committed vk + pk/ccs fetched from the manifest's active key-set
	//                (SHA-256-verified, cached). No flags, no env var, no dev key.
	//   --key NAME   same, selecting a different key-set from the manifest.
	//   --keys DIR   an explicit keys dir (advanced/custom keys); --dev allows insecure dev keys.
	vk := groth16.NewVerifyingKey(ecc.BLS12_381)
	var ccsPath, pkPath string
	pkSHA := "" // hex SHA-256 of pkPath when already verified (manifest path); empty = compute on demand

	if *keysDirFlag != "" || *dev {
		dir := keysDir(*keysDirFlag)
		if !haveKeys(dir) {
			if *dev {
				die("no keys at %s - run: groth16bls setup --dev --keys %s", dir, dir)
			}
			die("no Groth16 keys at %s - omit --keys to use the built-in manifest, run a ceremony, or use --dev", dir)
		}
		readFrom(filepath.Join(dir, vkFile), vk)
		if !*dev {
			// A key the manifest records as revoked stays refused, whatever the env pin says.
			if err := checkNotRevoked(sha256Hex(portableVKBytes(vk)), sha256File(filepath.Join(dir, vkFile))); err != nil {
				die("keys at %s: %v\nrefusing to prove with a revoked key", dir, err)
			}
			// FAIL CLOSED against an explicit dir: it must match the ceremony VK pinned in $ENV
			// (the canonical portable-v2 encoding of THIS vk.bin).
			want := strings.ToLower(strings.TrimSpace(os.Getenv(ceremonyVKEnv)))
			if want == "" {
				die("production proving from --keys requires the ceremony VK fingerprint in $%s "+
					"(or omit --keys to use the built-in manifest)", ceremonyVKEnv)
			}
			if got := sha256Hex(portableVKBytes(vk)); got != want {
				die("keys at %s do NOT match the ceremony VK pinned in $%s\n  want %s\n  got  %s\n"+
					"refusing to prove with an untrusted (possibly INSECURE dev) key", dir, ceremonyVKEnv, want, got)
			}
		}
		ccsPath = filepath.Join(dir, ccsFile)
		pkPath = filepath.Join(dir, pkFile)
	} else {
		man, err := keys.Load()
		if err != nil {
			die("%v", err)
		}
		ks, err := man.Resolve(*keySet)
		if err != nil {
			die("%v", err)
		}
		fmt.Fprintf(os.Stderr, "key-set %q (%d-participant ceremony, finalized %s)\n",
			ks.Name, ks.Ceremony.Participants, ks.Ceremony.Finalized)
		// The verifying key is committed (embedded). Its portable encoding must match the manifest's
		// pinned gate value ($ENV overrides) - this binds the binary to the published key.
		vkBytes, err := ks.VKBytes()
		if err != nil {
			die("read embedded vk: %v", err)
		}
		if _, err := vk.ReadFrom(bytes.NewReader(vkBytes)); err != nil {
			die("parse embedded vk: %v", err)
		}
		want := strings.ToLower(strings.TrimSpace(os.Getenv(ceremonyVKEnv)))
		if want == "" {
			want = ks.VKGateSHA256
		}
		if got := sha256Hex(portableVKBytes(vk)); got != want {
			die("embedded vk for key-set %q does NOT match the pinned gate value\n  want %s\n  got  %s",
				ks.Name, want, got)
		}
		// The proving key + constraint system are fetched on first use, SHA-256-verified, cached.
		cache, err := ks.CacheDir("")
		if err != nil {
			die("%v", err)
		}
		logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }
		if ccsPath, err = ks.EnsureCCS(cache, logf); err != nil {
			die("%v", err)
		}
		if pkPath, err = ks.EnsurePK(cache, logf); err != nil {
			die("%v", err)
		}
		pkSHA = ks.PKSHA256 // EnsurePK has just checked the file against it
	}

	ccs := groth16.NewCS(ecc.BLS12_381)
	tCcs := time.Now()
	readFrom(ccsPath, ccs)
	fmt.Fprintf(os.Stderr, "ccs loaded in %s\n", time.Since(tCcs).Round(time.Millisecond))
	pk := newProvingKey() // CPU or ICICLE pk type, per build tag
	loadProvingKey(pk, pkPath, pkSHA)

	sealWords := readSeal(*seal)
	assignment, err := stark.AssignReceipt(sealWords, nQueries)
	if err != nil {
		die("assign witness from seal: %v", err)
	}
	fullWit, err := frontend.NewWitness(assignment, ecc.BLS12_381.ScalarField())
	if err != nil {
		die("witness: %v", err)
	}
	pubWit, err := fullWit.Public()
	if err != nil {
		die("public witness: %v", err)
	}

	t := time.Now()
	proof, err := proveBackend(ccs, pk, fullWit) // CPU, or GPU under -tags icicle
	if err != nil {
		die("prove: %v", err)
	}
	fmt.Fprintf(os.Stderr, "proved (%s) in %s\n", proverBackend, time.Since(t).Round(time.Millisecond))

	if err := groth16.Verify(proof, vk, pubWit); err != nil {
		die("self-verify failed (this should never happen): %v", err)
	}

	if err := os.MkdirAll(*out, 0o755); err != nil {
		die("mkdir out: %v", err)
	}
	// gnark-native (canonical, round-trippable) ...
	writeTo(filepath.Join(*out, "proof.bin"), proof)
	writeTo(filepath.Join(*out, "public.bin"), pubWit)
	// ... plus portable v2 (commitment-aware, gnark-independent format for outside verifiers).
	if _, err := serialize.WritePortableProof(filepath.Join(*out, serialize.ProofFile), proof.(*groth16bls.Proof)); err != nil {
		die("write %s: %v", serialize.ProofFile, err)
	}
	if _, err := serialize.WritePortablePublic(filepath.Join(*out, serialize.PublicFile), pubWit, nPublic, serialize.NLimbsPerScalarNative); err != nil {
		die("write %s: %v", serialize.PublicFile, err)
	}
	// The VK too: the RISC Zero fork's prover reads it from here to fill the receipt's verifier
	// parameters. A relying party verifies against the key it pins itself, not this copy.
	if _, err := serialize.WritePortableVK(filepath.Join(*out, serialize.VKFile), vk.(*groth16bls.VerifyingKey)); err != nil {
		die("write %s: %v", serialize.VKFile, err)
	}
	fmt.Printf("wrote proof.bin/public.bin (gnark) + %s/%s/%s (portable v2) to %s "+
		"(5 public inputs, risc0 schema, nC=1)\n", serialize.ProofFile, serialize.PublicFile, serialize.VKFile, *out)
	fmt.Printf("%s here is the key that made the proof (sha256 %s); a relying party verifies against "+
		"the key it has pinned, not against this copy\n", serialize.VKFile, sha256Hex(portableVKBytes(vk)))
}

// cmdVerify checks that a Groth16 proof proves the statement the caller expects: a risc0 v3.2.0
// identity_bls receipt (the control root and control ID built into this binary) with the claim
// digest given by --claim-digest. The five public inputs are computed from that statement, not read
// from the proof's bundle; --public, if given, has to hold the same five values.
//
// The verifying key is --vk (a file the caller trusts) or the manifest's key-set (--key, default the
// active one). Keys from a directory with the INSECURE_DEV marker and keys the manifest records as
// revoked are refused unless --dev is given.
//
// The RISC Zero fork verifies these receipts natively in Rust (risc0/groth16, the same equation as
// rust/groth16-bls-verify); this command is the stand-alone check for the files `prove` writes.
func cmdVerify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	claimHex := fs.String("claim-digest", "", "expected ReceiptClaim digest, 64 hex digits as RISC Zero prints it (required)")
	vkPath := fs.String("vk", "", "verifying key you trust: vk.bin or vk.portable.bin (default: the manifest's key-set)")
	keySet := fs.String("key", "", "manifest key-set to take the verifying key from (default: the active one)")
	proofPath := fs.String("proof", "", "proof.portable.bin (the receipt's seal) or the gnark proof.bin (required)")
	pubPath := fs.String("public", "", "optional public.portable.bin or public.bin; must hold the statement's five inputs")
	dev := fs.Bool("dev", false, "accept INSECURE dev keys and revoked keys")
	_ = fs.Parse(args)
	if *claimHex == "" || *proofPath == "" {
		die("--claim-digest and --proof are required")
	}
	if *vkPath != "" && *keySet != "" {
		die("give either --vk or --key, not both")
	}
	claim, err := parseDigest(*claimHex)
	if err != nil {
		die("--claim-digest: %v", err)
	}
	st := risc0V320(claim)
	inputs, err := st.publicInputs()
	if err != nil {
		die("%v", err)
	}
	st.print(os.Stdout)

	vk, source := loadVerifyingKey(*vkPath, *keySet, *dev)
	fmt.Printf("verifying key: %s\n  sha256 of vk.portable.bin %s\n", source, sha256Hex(portableVKBytes(vk)))

	proofBytes, err := readBounded(*proofPath, serialize.PortableProofSize)
	if err != nil {
		die("read proof: %v", err)
	}
	var proof groth16.Proof
	switch len(proofBytes) {
	case serialize.PortableProofSize:
		proof, err = serialize.DecodePortableProof(proofBytes)
	case serialize.GnarkProofSize:
		proof, err = serialize.DecodeGnarkProof(proofBytes)
	default:
		err = fmt.Errorf("%d bytes; this circuit's proofs are %d bytes (proof.portable.bin) or %d (gnark proof.bin)",
			len(proofBytes), serialize.PortableProofSize, serialize.GnarkProofSize)
	}
	if err != nil {
		die("proof %s: %v", *proofPath, err)
	}

	if *pubPath != "" {
		pubBytes, err := readBounded(*pubPath, serialize.GnarkPublicSize)
		if err != nil {
			die("read public inputs: %v", err)
		}
		got, err := decodePublicFile(pubBytes)
		if err != nil {
			die("public inputs %s: %v", *pubPath, err)
		}
		if err := comparePublic(got, inputs); err != nil {
			die("%s does not hold the expected statement: %v", *pubPath, err)
		}
		fmt.Printf("%s holds the statement's five public inputs\n", *pubPath)
	}

	pubWit, err := witnessOf(inputs)
	if err != nil {
		die("public witness: %v", err)
	}
	if err := groth16.Verify(proof, vk, pubWit); err != nil {
		die("VERIFY FAILED: the proof does not prove this statement under this key: %v", err)
	}
	fmt.Println("OK: the Groth16 proof proves this statement under this key")
}

// loadVerifyingKey returns the Groth16 verifying key for verify and a description of where it came
// from. A file (--vk) may be vk.bin or vk.portable.bin, told apart by their sizes for this circuit;
// without --vk the key is the embedded one of a manifest key-set, which Resolve refuses when the
// key-set is revoked or when there is no active one.
func loadVerifyingKey(path, keySet string, dev bool) (groth16.VerifyingKey, string) {
	if path == "" {
		man, err := keys.Load()
		if err != nil {
			die("%v", err)
		}
		ks, err := man.Resolve(keySet)
		if err != nil {
			die("%v\npass --vk FILE with the verifying key you trust", err)
		}
		b, err := ks.VKBytes()
		if err != nil {
			die("read embedded vk: %v", err)
		}
		vk, err := serialize.DecodeGnarkVK(b)
		if err != nil {
			die("embedded vk of key-set %q: %v", ks.Name, err)
		}
		if got := sha256Hex(portableVKBytes(vk)); got != ks.VKGateSHA256 {
			die("embedded vk for key-set %q does not match the manifest\n  want %s\n  got  %s", ks.Name, ks.VKGateSHA256, got)
		}
		return vk, fmt.Sprintf("key-set %q from the manifest", ks.Name)
	}

	data, err := readBounded(path, serialize.GnarkVKSize)
	if err != nil {
		die("read verifying key: %v", err)
	}
	var vk *groth16bls.VerifyingKey
	switch len(data) {
	case serialize.PortableVKSize:
		vk, err = serialize.DecodePortableVK(data)
	case serialize.GnarkVKSize:
		vk, err = serialize.DecodeGnarkVK(data)
	default:
		err = fmt.Errorf("%d bytes; this circuit's verifying keys are %d bytes (vk.portable.bin) or %d (gnark vk.bin)",
			len(data), serialize.PortableVKSize, serialize.GnarkVKSize)
	}
	if err != nil {
		die("verifying key %s: %v", path, err)
	}
	if n := len(vk.G1.K) - 1 - len(vk.CommitmentKeys); n != nPublic {
		die("verifying key %s is for %d public inputs, this circuit has %d", path, n, nPublic)
	}
	if err := checkKeyFile(path, data, dev, sha256Hex(portableVKBytes(vk))); err != nil {
		die("verifying key %s: %v", path, err)
	}
	if dev {
		fmt.Fprintln(os.Stderr, "--dev: the key is not checked against the dev marker or the revoked key-sets")
	}
	return vk, fmt.Sprintf("file %s (sha256 %s)", path, sha256Hex(data))
}

// ---- key-dir helpers ----

func haveKeys(dir string) bool {
	for _, f := range []string{ccsFile, pkFile, vkFile} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			return false
		}
	}
	return true
}

// sha256Hex returns the lowercase hex SHA-256 of bytes.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// portableVKBytes returns the canonical portable-v2 encoding of a verifying key - the form the
// production fingerprint and the receipt's verifier_parameters are both taken over.
func portableVKBytes(vk groth16.VerifyingKey) []byte {
	var buf bytes.Buffer
	if err := serialize.EncodePortableVK(&buf, vk.(*groth16bls.VerifyingKey)); err != nil {
		die("encode vk for fingerprint: %v", err)
	}
	return buf.Bytes()
}

// ---- gnark (de)serialization (canonical WriteTo/ReadFrom) ----

func writeTo(path string, v io.WriterTo) {
	f, err := os.Create(path)
	if err != nil {
		die("create %s: %v", path, err)
	}
	if _, err := v.WriteTo(f); err != nil {
		_ = f.Close()
		die("write %s: %v", path, err)
	}
	// fsync + a checked Close so a crash or a deferred write-back error can't leave a silently
	// truncated key/proof file that later "looks" present.
	if err := f.Sync(); err != nil {
		_ = f.Close()
		die("sync %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		die("close %s: %v", path, err)
	}
}

func readFrom(path string, v io.ReaderFrom) {
	f, err := os.Open(path)
	if err != nil {
		die("open %s: %v", path, err)
	}
	defer f.Close()
	if _, err := v.ReadFrom(f); err != nil {
		die("read %s: %v", path, err)
	}
}

// ---- fast proving-key load (gnark raw dump; no point decompression) ----
//
// ReadFrom/WriteTo are the canonical COMPRESSED format: each curve point is decompressed on
// load (a sqrt per point), which for a multi-million-constraint key is minutes of CPU. gnark's
// WriteDump/ReadDump are a RAW memory dump — no decompression — loading in seconds. The ICICLE
// proving key inherits both from its embedded gnark base key (provingkey.go embeds
// groth16_bls12381.ProvingKey), so this works for both the CPU and the -tags icicle build.

type dumpReadable interface{ ReadDump(io.Reader) error }
type dumpWritable interface{ WriteDump(io.Writer) error }

// dumpFormatTag is the first token of a dump header; bump it to invalidate older dumps wholesale.
// dump2 (was dump1): the pk is identified by its SHA-256 instead of its size, so a different key of
// the same size (same circuit, another ceremony or setup) no longer matches an old dump.
const dumpFormatTag = "risc0-groth16bls-dump2"

// gnarkVersion reports the gnark module version this binary was built against. A raw dump made by a
// different gnark may have a different in-memory layout, so it is part of the dump's identity.
func gnarkVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/consensys/gnark" {
				return d.Version
			}
		}
	}
	return "unknown"
}

// dumpHeader is the one-line, self-describing header written at the front of a `<pk>.dump`. gnark's raw
// dump is build-, arch-, and version-specific and skips every check, so the header pins the dump to the
// exact binary and pk that produced it. A CPU-built dump fed to the GPU prover (or vice versa) carries
// a different backend here and is rejected, instead of being mis-read into a crash. pkSHA is the hex
// SHA-256 of the compressed pk the dump was made from (see pkSHA256).
func dumpHeader(pkSHA string) string {
	return fmt.Sprintf("%s backend=%s goarch=%s gnark=%s pksha256=%s\n",
		dumpFormatTag, proverBackend, runtime.GOARCH, gnarkVersion(), pkSHA)
}

// pkSHA256 returns known when it is set (the manifest path, where EnsurePK has just checked the file
// against it), else the SHA-256 of the file at pkPath. Hashing the ~2 GB key takes seconds, against
// minutes for the decompressing ReadFrom the dump replaces.
func pkSHA256(pkPath, known string) string {
	if known != "" {
		return known
	}
	return sha256File(pkPath)
}

// openMatchingDump opens dumpPath and checks its header against the running binary. On a match it
// returns a reader positioned at the raw dump (ready for ReadDump) plus the open file for the caller to
// close. On any mismatch - different build/arch/gnark, a different pk, an old dump1 or headerless dump,
// or an unreadable file - it logs the reason, closes the file, and returns ok=false so the caller falls
// back to the safe compressed ReadFrom.
func openMatchingDump(dumpPath, pkSHA string) (io.Reader, *os.File, bool) {
	f, err := os.Open(dumpPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pk dump %s: %v; using ReadFrom\n", dumpPath, err)
		return nil, nil, false
	}
	br := bufio.NewReaderSize(f, 1<<22)
	got, err := br.ReadString('\n')
	want := dumpHeader(pkSHA)
	if err != nil || got != want {
		fmt.Fprintf(os.Stderr, "ignoring pk dump (header mismatch): got %q want %q; using ReadFrom\n",
			strings.TrimSpace(got), strings.TrimSpace(want))
		_ = f.Close()
		return nil, nil, false
	}
	return br, f, true
}

// loadProvingKey loads pk from a raw `<pkPath>.dump` (WriteDump format) when one is present whose
// header matches this binary, else the compressed pkPath via ReadFrom. Generate the dump once with
// `groth16bls dump` so prove never pays the decompression cost.
//
// The raw dump is build-, arch-, and gnark-version-specific and skips subgroup checks; a dump produced
// by a different build (e.g. the CPU binary feeding the GPU prover) is NOT interchangeable and would be
// mis-read into a crash. Each dump carries a header (see dumpHeader); loadProvingKey uses it only on an
// exact match via openMatchingDump and otherwise falls back to ReadFrom, so a mismatched or stale dump
// is ignored rather than trusted. knownSHA is the pk's already verified SHA-256, or "" to hash the file;
// the file is hashed only when a dump is present.
func loadProvingKey(pk groth16.ProvingKey, pkPath, knownSHA string) {
	dumpPath := pkPath + ".dump"
	if fi, err := os.Stat(dumpPath); err == nil && fi.Size() > 0 {
		if r, f, ok := openMatchingDump(dumpPath, pkSHA256(pkPath, knownSHA)); ok {
			defer f.Close()
			dr, ok := pk.(dumpReadable)
			if !ok {
				die("proving key type %T does not support ReadDump", pk)
			}
			t := time.Now()
			if err := dr.ReadDump(r); err != nil {
				die("ReadDump %s: %v", dumpPath, err)
			}
			fmt.Fprintf(os.Stderr, "pk loaded (dump, no decompression) in %s\n", time.Since(t).Round(time.Millisecond))
			return
		}
	}
	t := time.Now()
	readFrom(pkPath, pk)
	fmt.Fprintf(os.Stderr, "pk loaded (compressed ReadFrom) in %s\n", time.Since(t).Round(time.Millisecond))
}

func writeDump(path, header string, dw dumpWritable) {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		die("create %s: %v", tmp, err)
	}
	bw := bufio.NewWriterSize(f, 1<<22)
	t := time.Now()
	fail := func(format string, a ...any) {
		_ = f.Close()
		_ = os.Remove(tmp)
		die(format, a...)
	}
	if _, err := bw.WriteString(header); err != nil {
		fail("write dump header %s: %v", tmp, err)
	}
	if err := dw.WriteDump(bw); err != nil {
		fail("WriteDump %s: %v", tmp, err)
	}
	if err := bw.Flush(); err != nil {
		fail("flush %s: %v", tmp, err)
	}
	if err := f.Sync(); err != nil {
		fail("sync %s: %v", tmp, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		die("close %s: %v", tmp, err)
	}
	// Publish atomically: a crashed dump leaves only <path>.tmp, which loadProvingKey ignores.
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		die("rename %s -> %s: %v", tmp, path, err)
	}
	fmt.Fprintf(os.Stderr, "WriteDump %s in %s\n", path, time.Since(t).Round(time.Second))
}

func sha256File(path string) string {
	f, err := os.Open(path)
	if err != nil {
		die("open %s: %v", path, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, bufio.NewReaderSize(f, 1<<22)); err != nil {
		die("hash %s: %v", path, err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// cmdDump converts the compressed pk.bin into a raw `pk.bin.dump` (gnark WriteDump) that prove
// loads via ReadDump without per-point decompression. Run ONCE (e.g. at image build); the slow
// ReadFrom is paid here, not on every prove. With --check it additionally round-trips the dump
// (ReadDump -> re-WriteDump) and asserts byte-identity, validating that the dump faithfully
// restores the real ceremony key (no dev keys, no vk, no prove needed).
func cmdDump(args []string) {
	fs := flag.NewFlagSet("dump", flag.ExitOnError)
	keysDirFlag := fs.String("keys", "", "explicit keys dir containing pk.bin")
	keySet := fs.String("key", "", "manifest key-set (when --keys is not given)")
	check := fs.Bool("check", false, "round-trip the dump and assert byte-identity")
	_ = fs.Parse(args)

	var pkPath, knownSHA string
	if *keysDirFlag != "" {
		pkPath = filepath.Join(*keysDirFlag, pkFile)
	} else {
		man, err := keys.Load()
		if err != nil {
			die("%v", err)
		}
		ks, err := man.Resolve(*keySet)
		if err != nil {
			die("%v", err)
		}
		cache, err := ks.CacheDir("")
		if err != nil {
			die("%v", err)
		}
		logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }
		if pkPath, err = ks.EnsurePK(cache, logf); err != nil {
			die("%v", err)
		}
		knownSHA = ks.PKSHA256
	}

	pk := newProvingKey()
	t := time.Now()
	readFrom(pkPath, pk)
	fmt.Fprintf(os.Stderr, "pk ReadFrom (compressed) in %s\n", time.Since(t).Round(time.Second))

	dw, ok := pk.(dumpWritable)
	if !ok {
		die("proving key type %T does not support WriteDump", pk)
	}
	dumpPath := pkPath + ".dump"
	pkSHA := pkSHA256(pkPath, knownSHA)
	header := dumpHeader(pkSHA)
	writeDump(dumpPath, header, dw)
	fmt.Printf("wrote %s\n", dumpPath)

	if *check {
		pk2 := newProvingKey()
		dr, ok := pk2.(dumpReadable)
		if !ok {
			die("proving key type %T does not support ReadDump", pk2)
		}
		r, f, ok := openMatchingDump(dumpPath, pkSHA)
		if !ok {
			die("dump header check failed for %s", dumpPath)
		}
		t = time.Now()
		if err := dr.ReadDump(r); err != nil {
			die("ReadDump (check): %v", err)
		}
		_ = f.Close()
		fmt.Fprintf(os.Stderr, "ReadDump (check) in %s\n", time.Since(t).Round(time.Millisecond))
		dw2, ok := pk2.(dumpWritable)
		if !ok {
			die("reloaded key type %T does not support WriteDump", pk2)
		}
		checkPath := dumpPath + ".check"
		writeDump(checkPath, header, dw2)
		a := sha256File(dumpPath)
		b := sha256File(checkPath)
		_ = os.Remove(checkPath)
		if a != b {
			die("ROUND-TRIP MISMATCH: dump %s != re-dump %s", a, b)
		}
		fmt.Printf("round-trip OK: dump sha256 %s stable across ReadDump->WriteDump\n", a)
	}
}

func readSeal(path string) []uint32 {
	b, err := os.ReadFile(path)
	if err != nil {
		die("read seal %s: %v", path, err)
	}
	if len(b)%4 != 0 {
		die("seal length %d not a multiple of 4", len(b))
	}
	w := make([]uint32, len(b)/4)
	for i := range w {
		w[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	return w
}
