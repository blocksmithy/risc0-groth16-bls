// Command diffharness runs the accept/reject differential (DIFFERENTIAL_HARNESS.md):
//
//	diffharness gen     -seal SEAL.bin -out DIR      write the corpus (DIR/manifest.json, DIR/seals/)
//	diffharness circuit -corpus DIR -out FILE        circuit verdicts (compiled R1CS, about 6 minutes)
//	diffharness diff    -corpus DIR -circuit FILE [-risc0 FILE]
//
// diff exits non-zero on any case where the circuit and RISC0 disagree, where an oracle read
// different bytes than the manifest recorded, or where a verdict differs from the corpus prediction.
// Without -risc0 it checks the circuit against the predictions only.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/consensys/gnark/logger"
	"github.com/rs/zerolog"

	"github.com/blocksmithy/risc0-groth16-bls/go/diffharness"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "gen":
		err = gen(os.Args[2:])
	case "circuit":
		err = circuit(os.Args[2:])
	case "diff":
		err = diff(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "diffharness:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: diffharness gen|circuit|diff [flags] (see go doc ./cmd/diffharness)")
	os.Exit(2)
}

func gen(args []string) error {
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	sealPath := fs.String("seal", "", "base seal (the committed testdata/identity_bls/seal.bin)")
	extraPath := fs.String("extra", "", "optional extra.json listing more valid seals (Phase 3)")
	out := fs.String("out", "", "corpus directory to create")
	fs.Parse(args)
	if *sealPath == "" || *out == "" {
		return fmt.Errorf("gen needs -seal and -out")
	}
	base, _, err := diffharness.ReadSealFile(*sealPath)
	if err != nil {
		return err
	}
	var extras []diffharness.LoadedExtra
	if *extraPath != "" {
		if extras, err = diffharness.LoadExtras(*extraPath); err != nil {
			return err
		}
	}
	m, err := diffharness.WriteCorpus(*out, base, extras)
	if err != nil {
		return err
	}
	fmt.Printf("wrote %d cases (%d extra valid seals) to %s (base sha256 %s)\n",
		len(m.Cases), len(extras), *out, m.BaseSHA256)
	return nil
}

func circuit(args []string) error {
	fs := flag.NewFlagSet("circuit", flag.ExitOnError)
	dir := fs.String("corpus", "", "corpus directory")
	out := fs.String("out", "", "verdict file to write")
	format := fs.String("format", "groth16", "constraint system: groth16 (R1CS) or plonk (sparse)")
	fs.Parse(args)
	if *dir == "" || *out == "" {
		return fmt.Errorf("circuit needs -corpus and -out")
	}
	logger.Set(zerolog.Nop())
	m, err := diffharness.ReadManifest(*dir)
	if err != nil {
		return err
	}
	t0 := time.Now()
	var o *diffharness.CircuitOracle
	var form string
	switch *format {
	case "groth16":
		o, err = diffharness.NewCircuitOracle()
		form = "R1CS"
	case "plonk":
		o, err = diffharness.NewPlonkCircuitOracle()
		form = "sparse constraint system (PLONK)"
	default:
		return fmt.Errorf("unknown -format %q", *format)
	}
	if err != nil {
		return err
	}
	fmt.Printf("compiled %d constraints in %s\n", o.NbConstraints(), time.Since(t0).Round(time.Second))
	vf := &diffharness.VerdictFile{
		Version: diffharness.ManifestVersion,
		Oracle:  "circuit: go/stark ReceiptTemplate(50), compiled " + form + ", honest-hint solve",
		Provenance: map[string]string{
			"nb_constraints": strconv.Itoa(o.NbConstraints()),
			"claim_digest":   m.ClaimDigest,
		},
	}
	for i := range m.Cases {
		c := &m.Cases[i]
		t := time.Now()
		seal, sum, rerr := diffharness.ReadSealFile(filepath.Join(*dir, c.File))
		var v diffharness.Verdict
		if rerr != nil {
			v = diffharness.Verdict{Stage: "read", Reason: rerr.Error()}
		} else {
			v = o.Decide(seal, m.StatementFor(c))
		}
		v.ID, v.SHA256 = c.ID, sum
		vf.Verdicts = append(vf.Verdicts, v)
		verdict := "accept"
		if !v.Accept {
			verdict = "reject@" + v.Stage
		}
		fmt.Printf("[%3d/%d] %-44s %-14s %s\n", i+1, len(m.Cases), c.ID, verdict, time.Since(t).Round(time.Millisecond))
	}
	return diffharness.WriteVerdicts(*out, vf)
}

func diff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	dir := fs.String("corpus", "", "corpus directory")
	cPath := fs.String("circuit", "", "circuit verdict file")
	rPath := fs.String("risc0", "", "RISC0 verdict file (optional)")
	fs.Parse(args)
	if *dir == "" || *cPath == "" {
		return fmt.Errorf("diff needs -corpus and -circuit")
	}
	m, err := diffharness.ReadManifest(*dir)
	if err != nil {
		return err
	}
	cv, err := diffharness.ReadVerdicts(*cPath)
	if err != nil {
		return err
	}
	var rv *diffharness.VerdictFile
	if *rPath != "" {
		if rv, err = diffharness.ReadVerdicts(*rPath); err != nil {
			return err
		}
		for k, v := range rv.Provenance {
			fmt.Printf("risc0 oracle %s: %s\n", k, v)
		}
	}
	rep := diffharness.Diff(m, cv, rv)
	rep.Print(os.Stdout)
	if rep.Failures > 0 {
		return fmt.Errorf("%d failing cases", rep.Failures)
	}
	return nil
}
