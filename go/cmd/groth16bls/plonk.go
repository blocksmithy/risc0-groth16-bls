package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/plonk"
	plonkgnark "github.com/consensys/gnark/backend/plonk/bls12-381"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"

	"github.com/pitcon/stark-to-snark-bls/go/plonkbls"
	"github.com/pitcon/stark-to-snark-bls/go/serialize"
	"github.com/pitcon/stark-to-snark-bls/go/stark"
)

// The PLONK side of the CLI: the same circuit, seal and public inputs as Groth16, another proof system.
// Its files are the portable ones only (vk/proof/public.portable.bin).

const (
	formatGroth16 = "groth16"
	formatPlonk   = "plonk"
	scsFile       = "scs.bin"
)

// takeFormat removes --format from the arguments and returns its value, groth16 if it is absent.
func takeFormat(args []string) (format string, rest []string, err error) {
	seen := false
	for i := 0; i < len(args); i++ {
		name, value, hasValue := strings.Cut(args[i], "=")
		if name != "--format" && name != "-format" {
			rest = append(rest, args[i])
			continue
		}
		if !hasValue {
			if i++; i == len(args) {
				return "", nil, fmt.Errorf("--format needs a value (%s or %s)", formatGroth16, formatPlonk)
			}
			value = args[i]
		}
		if seen {
			return "", nil, fmt.Errorf("--format is given twice")
		}
		if value != formatGroth16 && value != formatPlonk {
			return "", nil, fmt.Errorf("unknown --format %q (want %s or %s)", value, formatGroth16, formatPlonk)
		}
		format, seen = value, true
	}
	if !seen {
		format = formatGroth16
	}
	return format, rest, nil
}

// plonkCommand returns the PLONK version of a subcommand, or nil if there is none.
func plonkCommand(name string) func([]string) {
	switch name {
	case "setup":
		return cmdPlonkSetup
	case "prove":
		return cmdPlonkProve
	case "verify":
		return cmdPlonkVerify
	case "circuit-id":
		return cmdPlonkCircuitID
	}
	return nil
}

// plonkKeysDir: --keys flag > $RISC0_PLONK_BLS_HOME > ~/.risc0/plonk-bls. Never the Groth16 directory:
// both hold a pk.bin.
func plonkKeysDir(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	if e := os.Getenv("RISC0_PLONK_BLS_HOME"); e != "" {
		return e
	}
	home, err := os.UserHomeDir()
	if err != nil {
		die("cannot resolve home dir for default keys location: %v", err)
	}
	return filepath.Join(home, ".risc0", "plonk-bls")
}

func compilePlonk() constraint.ConstraintSystem {
	t := time.Now()
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), scs.NewBuilder, stark.ReceiptTemplate(nQueries))
	if err != nil {
		die("compile: %v", err)
	}
	fmt.Fprintf(os.Stderr, "compiled %d gates in %s\n", ccs.GetNbConstraints(), time.Since(t).Round(time.Second))
	return ccs
}

// cmdPlonkSetup builds the PLONK keys from public KZG parameters. There is nothing secret in it, so
// unlike the Groth16 setup this is how production keys are made, by everyone for themselves; the result
// has to be the pinned key.
func cmdPlonkSetup(args []string) {
	fs := flag.NewFlagSet("setup --format plonk", flag.ExitOnError)
	keys := fs.String("keys", "", "keys dir (default: $RISC0_PLONK_BLS_HOME or ~/.risc0/plonk-bls)")
	commons := fs.String("commons", "", "sealed phase-1 file with the Filecoin powers of tau (commons.bin)")
	dev := fs.Bool("dev", false, "INSECURE parameters made on the spot - for risc0 dev mode only")
	_ = fs.Parse(args)
	if (*commons == "") == !*dev {
		die("give either --commons FILE (the real key) or --dev (insecure)")
	}
	dir := plonkKeysDir(*keys)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		die("mkdir keys dir: %v", err)
	}
	// Never leave the files of an older run next to new ones.
	marker := filepath.Join(dir, devMarker)
	for _, f := range []string{scsFile, pkFile, plonkbls.VKFile, plonkbls.KeyFile, devMarker} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !os.IsNotExist(err) {
			die("remove old %s: %v", f, err)
		}
	}

	ccs := compilePlonk()
	id, err := plonkbls.Identify(ccs, nQueries)
	if err != nil {
		die("%v", err)
	}
	t := time.Now()
	var srs *plonkbls.SRS
	if *dev {
		if err := os.WriteFile(marker, []byte("insecure dev keys; do not use for production proofs\n"), 0o644); err != nil {
			die("write dev marker: %v", err)
		}
		srs, err = plonkbls.InsecureDevSRS(id.DomainSize)
	} else {
		srs, err = plonkbls.ReadCommons(*commons, id.DomainSize, plonkbls.FilecoinTauG2)
	}
	if err != nil {
		die("KZG parameters: %v", err)
	}
	fmt.Fprintf(os.Stderr, "KZG parameters for a domain of %d ready in %s\n", id.DomainSize, time.Since(t).Round(time.Second))

	t = time.Now()
	pk, err := plonkbls.Setup(ccs, srs)
	if err != nil {
		die("setup: %v", err)
	}
	fmt.Fprintf(os.Stderr, "keys computed in %s\n", time.Since(t).Round(time.Second))

	vk, err := plonkbls.PortableVK(pk.Vk)
	if err != nil {
		die("%v", err)
	}
	tau2 := pk.Vk.Kzg.G2[1].Bytes()
	keyJSON, err := json.MarshalIndent(plonkbls.KeyID{
		Circuit: id, TauG2: fmt.Sprintf("%x", tau2[:]), VKSHA256: plonkbls.SHA256Hex(vk),
	}, "", "  ")
	if err != nil {
		die("%v", err)
	}
	writeTo(filepath.Join(dir, scsFile), ccs)
	writePlonkPK(filepath.Join(dir, pkFile), pk)
	writeBytes(filepath.Join(dir, plonkbls.VKFile), vk)
	writeBytes(filepath.Join(dir, plonkbls.KeyFile), append(keyJSON, '\n'))

	if *dev {
		fmt.Printf("wrote INSECURE dev PLONK keys to %s\n", dir)
		return
	}
	if err := plonkbls.CheckPinned(pk.Vk); err != nil {
		die("wrote PLONK keys to %s, but `prove` will refuse them: %v\n"+
			"If the circuit was changed on purpose, copy %s and %s from there to go/plonkbls and rebuild.",
			dir, err, plonkbls.KeyFile, plonkbls.VKFile)
	}
	fmt.Printf("wrote PLONK keys to %s; the verifying key is the pinned one\n", dir)
}

func cmdPlonkProve(args []string) {
	fs := flag.NewFlagSet("prove --format plonk", flag.ExitOnError)
	keys := fs.String("keys", "", "keys dir (default: $RISC0_PLONK_BLS_HOME or ~/.risc0/plonk-bls)")
	seal := fs.String("seal", "", "path to the identity_bls seal.bin")
	out := fs.String("out", ".", "output dir for the portable proof, public inputs and verifying key")
	dev := fs.Bool("dev", false, "allow INSECURE dev keys (risc0 dev mode)")
	_ = fs.Parse(args)
	if *seal == "" {
		die("--seal is required")
	}
	assignment, err := stark.AssignReceipt(readSeal(*seal), nQueries)
	if err != nil {
		die("assign witness from seal: %v", err)
	}
	w, err := frontend.NewWitness(assignment, ecc.BLS12_381.ScalarField())
	if err != nil {
		die("witness: %v", err)
	}

	dir := plonkKeysDir(*keys)
	t := time.Now()
	pk := readPlonkPK(filepath.Join(dir, pkFile), dir)
	// FAIL CLOSED before the costly part. Prove checks its result against this same key.
	if !*dev {
		if err := plonkbls.CheckPinned(pk.Vk); err != nil {
			die("keys at %s: %v\nrefusing to prove with an untrusted (possibly INSECURE dev) key", dir, err)
		}
	}
	ccs := plonk.NewCS(ecc.BLS12_381)
	readFrom(filepath.Join(dir, scsFile), ccs)
	fmt.Fprintf(os.Stderr, "keys loaded in %s\n", time.Since(t).Round(time.Millisecond))

	t = time.Now()
	vk, proof, public, err := plonkbls.Prove(ccs, pk, w)
	if err != nil {
		die("prove: %v", err)
	}
	fmt.Fprintf(os.Stderr, "proved and checked (plonk, cpu) in %s\n", time.Since(t).Round(time.Millisecond))

	if err := os.MkdirAll(*out, 0o755); err != nil {
		die("mkdir out: %v", err)
	}
	writeBytes(filepath.Join(*out, serialize.ProofFile), proof)
	writeBytes(filepath.Join(*out, serialize.PublicFile), public)
	writeBytes(filepath.Join(*out, serialize.VKFile), vk)
	fmt.Printf("wrote %s/%s/%s (portable PLONK v1) to %s (5 public inputs, risc0 schema)\n",
		serialize.ProofFile, serialize.PublicFile, serialize.VKFile, *out)
}

// cmdPlonkVerify checks a portable proof, by default against the key pinned in this binary.
func cmdPlonkVerify(args []string) {
	fs := flag.NewFlagSet("verify --format plonk", flag.ExitOnError)
	vkPath := fs.String("vk", "", "path to a vk.portable.bin you trust (default: the pinned key)")
	proofPath := fs.String("proof", "", "path to proof.portable.bin")
	pubPath := fs.String("public", "", "path to public.portable.bin")
	_ = fs.Parse(args)
	if *proofPath == "" || *pubPath == "" {
		die("--proof and --public are required")
	}
	var vk []byte
	if *vkPath != "" {
		vk = readBytes(*vkPath)
	} else {
		_, pinned, err := plonkbls.Pinned()
		if err != nil {
			die("%v", err)
		}
		if vk, err = plonkbls.PortableVK(pinned); err != nil {
			die("%v", err)
		}
	}
	if err := plonkbls.Verify(vk, readBytes(*proofPath), readBytes(*pubPath)); err != nil {
		die("VERIFY FAILED: %v", err)
	}
	fmt.Println("OK: PLONK proof verifies against vk + public (risc0 schema)")
}

// cmdPlonkCircuitID prints the fingerprint of the PLONK circuit; --check compares it with the pin.
func cmdPlonkCircuitID(args []string) {
	fs := flag.NewFlagSet("circuit-id --format plonk", flag.ExitOnError)
	check := fs.Bool("check", false, "compare with the circuit of the pinned key; exit non-zero on any drift")
	_ = fs.Parse(args)
	id, err := plonkbls.Identify(compilePlonk(), nQueries)
	if err != nil {
		die("circuit-id: %v", err)
	}
	if *check {
		pin, _, err := plonkbls.Pinned()
		if err != nil {
			die("%v", err)
		}
		if pin.Circuit != id {
			die("CIRCUIT DRIFT - the pinned PLONK key is for another circuit:\n  pinned:  %+v\n  current: %+v", pin.Circuit, id)
		}
		fmt.Fprintln(os.Stderr, "circuit-id matches the pinned key")
	}
	out, _ := json.MarshalIndent(id, "", "  ")
	fmt.Println(string(out))
}

// ---- files ----

// writePlonkPK writes the proving key without point compression: 1.6 GB instead of 0.8 GB, but it loads
// without a square root per point.
func writePlonkPK(path string, pk *plonkgnark.ProvingKey) {
	f, err := os.Create(path)
	if err != nil {
		die("create %s: %v", path, err)
	}
	w := bufio.NewWriterSize(f, 1<<22)
	if _, err = pk.WriteRawTo(w); err == nil {
		err = w.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		die("write %s: %v", path, err)
	}
}

// readPlonkPK skips the subgroup checks on the parameters. A damaged key cannot produce a wrong result:
// the verifying key is compared with the pin, and Prove verifies every proof against it.
func readPlonkPK(path, dir string) *plonkgnark.ProvingKey {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		die("no PLONK keys at %s - run: groth16bls setup --format plonk --commons commons.bin --keys %s", dir, dir)
	}
	if err != nil {
		die("open %s: %v", path, err)
	}
	defer f.Close()
	var pk plonkgnark.ProvingKey
	if _, err := pk.UnsafeReadFrom(bufio.NewReaderSize(f, 1<<22)); err != nil {
		die("read %s: %v", path, err)
	}
	return &pk
}

func writeBytes(path string, b []byte) {
	f, err := os.Create(path)
	if err != nil {
		die("create %s: %v", path, err)
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		die("write %s: %v", path, err)
	}
}

func readBytes(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		die("read %s: %v", path, err)
	}
	return b
}
