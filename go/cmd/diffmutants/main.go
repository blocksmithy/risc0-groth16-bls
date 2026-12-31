// Command diffmutants measures how well the differential corpus detects a weakened circuit
// (DIFFERENTIAL_HARNESS.md, "Mutation testing"). For each mutant in diffharness.Mutants it copies
// the go module's tracked files to a temporary directory, applies the mutant, builds the circuit
// oracle from the copy, runs it over an existing corpus and diffs the verdicts against the RISC0
// verdicts of that corpus (a circuit mutant cannot change RISC0's verdicts). It exits non-zero if
// any mutant's outcome (killed or survived) differs from its expectation.
//
//	diffmutants -corpus DIR -risc0 FILE [-only NAME] [-work DIR]
//
// Run it from the go module root. About 4 minutes per mutant.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/blocksmithy/risc0-groth16-bls/go/diffharness"
)

func main() {
	corpus := flag.String("corpus", "", "corpus directory (from diffharness gen)")
	risc0 := flag.String("risc0", "", "RISC0 verdicts for that corpus")
	only := flag.String("only", "", "run only the mutant with this name")
	work := flag.String("work", "", "parent directory for the temporary module copies (default: system temp)")
	flag.Parse()
	if *corpus == "" || *risc0 == "" {
		fmt.Fprintln(os.Stderr, "usage: diffmutants -corpus DIR -risc0 FILE [-only NAME] [-work DIR]")
		os.Exit(2)
	}
	if err := run(*corpus, *risc0, *only, *work); err != nil {
		fmt.Fprintln(os.Stderr, "diffmutants:", err)
		os.Exit(1)
	}
}

func run(corpusDir, risc0Path, only, work string) error {
	corpusDir, _ = filepath.Abs(corpusDir)
	risc0Path, _ = filepath.Abs(risc0Path)
	m, err := diffharness.ReadManifest(corpusDir)
	if err != nil {
		return err
	}
	rv, err := diffharness.ReadVerdicts(risc0Path)
	if err != nil {
		return err
	}
	files, err := trackedFiles()
	if err != nil {
		return err
	}
	unexpected := 0
	ran := 0
	for _, mu := range diffharness.Mutants {
		if only != "" && mu.Name != only {
			continue
		}
		ran++
		t0 := time.Now()
		killed, failing, err := runMutant(mu, files, m, rv, corpusDir, work)
		if err != nil {
			return fmt.Errorf("%s: %w", mu.Name, err)
		}
		outcome := "survived"
		if killed {
			outcome = fmt.Sprintf("killed by %d cases (e.g. %s)", len(failing), strings.Join(first(failing, 3), ", "))
		}
		mark := "ok  "
		if killed != mu.Killed {
			mark = "UNEXPECTED"
			unexpected++
		}
		fmt.Printf("%-10s %-38s %s  [%s]\n", mark, mu.Name, outcome, time.Since(t0).Round(time.Second))
	}
	if ran == 0 {
		return fmt.Errorf("no mutant named %q", only)
	}
	fmt.Printf("%d mutants, %d with an unexpected outcome\n", ran, unexpected)
	if unexpected > 0 {
		return fmt.Errorf("%d unexpected outcomes", unexpected)
	}
	return nil
}

// trackedFiles lists the module's tracked files (relative to the module root, the working dir).
func trackedFiles() ([]string, error) {
	out, err := exec.Command("git", "ls-files", "-z", ".").Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files: %w", err)
	}
	var fs []string
	for _, f := range strings.Split(string(out), "\x00") {
		if f != "" {
			fs = append(fs, f)
		}
	}
	return fs, nil
}

func runMutant(mu diffharness.Mutant, files []string, m *diffharness.Manifest, rv *diffharness.VerdictFile,
	corpusDir, work string) (bool, []string, error) {
	tmp, err := os.MkdirTemp(work, "diffmutant-")
	if err != nil {
		return false, nil, err
	}
	defer os.RemoveAll(tmp)
	src := filepath.Join(tmp, "go")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return false, nil, err
		}
		if filepath.ToSlash(f) == mu.File {
			if n := strings.Count(string(b), mu.Old); n != 1 {
				return false, nil, fmt.Errorf("snippet occurs %d times in %s", n, mu.File)
			}
			b = []byte(strings.Replace(string(b), mu.Old, mu.New, 1))
		}
		dst := filepath.Join(src, f)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return false, nil, err
		}
		if err := os.WriteFile(dst, b, 0o644); err != nil {
			return false, nil, err
		}
	}
	bin := filepath.Join(tmp, "diffharness")
	build := exec.Command("go", "build", "-o", bin, "./cmd/diffharness")
	build.Dir = src
	build.Env = append(os.Environ(), "GOTOOLCHAIN=auto")
	if out, err := build.CombinedOutput(); err != nil {
		return false, nil, fmt.Errorf("build mutated module: %v\n%s", err, out)
	}
	verdicts := filepath.Join(tmp, "circuit.json")
	runOracle := exec.Command(bin, "circuit", "-corpus", corpusDir, "-out", verdicts)
	if out, err := runOracle.CombinedOutput(); err != nil {
		return false, nil, fmt.Errorf("circuit oracle: %v\n%s", err, out)
	}
	cv, err := diffharness.ReadVerdicts(verdicts)
	if err != nil {
		return false, nil, err
	}
	rep := diffharness.Diff(m, cv, rv)
	var failing []string
	for _, row := range rep.Rows {
		if len(row.Problems) > 0 {
			failing = append(failing, row.ID)
		}
	}
	return len(failing) > 0, failing, nil
}

func first(s []string, n int) []string {
	if len(s) < n {
		return s
	}
	return s[:n]
}
