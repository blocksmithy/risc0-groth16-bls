package diffharness

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// Divergence is a pinned, explained difference between the circuit's and RISC0's accept sets
// (the machine-readable twin of SOUNDNESS.md "Accepted divergences"). None of the current entries
// can be exercised by the corpus; Why says why. The differ therefore tolerates no divergence at
// all. An exercisable entry would need its cases, the per-oracle expected verdicts and an anti-rot
// check (fail if it stops diverging) added to Diff first.
type Divergence struct {
	ID   string
	Kind string
	Why  string
}

// Allowlist: D1 (is_digest_valid) was closed on 2026-11-30 when the seal parser started rejecting
// non-canonical digests and field words, so the corpus's encoding twins must now be rejected by both
// oracles. What remains cannot be exercised by seal mutation.
var Allowlist = []Divergence{
	{ID: "D2", Kind: "circuit stricter (po2 pinned to 18)",
		Why: "not exercisable: identity_bls always proves at recursion po2 18, and a seal for another " +
			"po2 has another length, which both oracles reject; the po2/* cases cover the same-length " +
			"variants"},
	{ID: "D4", Kind: "circuit stricter (zero E4Inv divisor is unsatisfiable, RISC0 computes 0)",
		Why: "not exercisable by seal mutation: needs a query point where a DEEP/FRI divisor vanishes, " +
			"which the transcript does not let a seal choose; audit-only (SOUNDNESS.md)"},
}

// Row is the differ's result for one case.
type Row struct {
	ID, Surface    string
	Expect         Expectation
	Circuit, RISC0 *Verdict
	Problems       []string
}

// Report is the differ's result for a corpus.
type Report struct {
	Rows      []Row
	Failures  int
	HaveRISC0 bool
}

// Diff joins the manifest with the circuit verdicts and, if present, the RISC0 verdicts. Without
// RISC0 verdicts the circuit is checked against the predicted verdicts only (Phase 1). Every case
// must have a verdict from each oracle, computed over the same bytes (SHA-256).
func Diff(m *Manifest, circuit, risc0 *VerdictFile) *Report {
	index := func(vf *VerdictFile) map[string]*Verdict {
		out := map[string]*Verdict{}
		if vf != nil {
			for i := range vf.Verdicts {
				out[vf.Verdicts[i].ID] = &vf.Verdicts[i]
			}
		}
		return out
	}
	cv, rv := index(circuit), index(risc0)
	rep := &Report{HaveRISC0: risc0 != nil}
	for _, c := range m.Cases {
		row := Row{ID: c.ID, Surface: c.Surface, Expect: c.Expect, Circuit: cv[c.ID], RISC0: rv[c.ID]}
		bad := func(f string, a ...any) { row.Problems = append(row.Problems, fmt.Sprintf(f, a...)) }

		if row.Circuit == nil {
			bad("no circuit verdict")
		} else {
			if row.Circuit.SHA256 != c.SHA256 {
				bad("circuit read different bytes (sha256 %s, manifest %s)", row.Circuit.SHA256, c.SHA256)
			}
			if row.Circuit.Accept != c.Expect.Accept {
				bad("circuit accept=%v, predicted %v", row.Circuit.Accept, c.Expect.Accept)
			} else if !c.Expect.Accept && row.Circuit.Stage != c.Expect.Stage {
				bad("circuit rejected at %q, predicted %q", row.Circuit.Stage, c.Expect.Stage)
			}
		}
		if rep.HaveRISC0 {
			if row.RISC0 == nil {
				bad("no RISC0 verdict")
			} else {
				if row.RISC0.SHA256 != c.SHA256 {
					bad("RISC0 read different bytes (sha256 %s, manifest %s)", row.RISC0.SHA256, c.SHA256)
				}
				if row.RISC0.Accept != c.Expect.Accept {
					bad("RISC0 accept=%v, predicted %v (the prediction is wrong)", row.RISC0.Accept, c.Expect.Accept)
				}
				if row.Circuit != nil && row.Circuit.Accept != row.RISC0.Accept {
					bad("DIVERGENCE: circuit accept=%v, RISC0 accept=%v", row.Circuit.Accept, row.RISC0.Accept)
				}
			}
		}
		if len(row.Problems) > 0 {
			rep.Failures++
		}
		rep.Rows = append(rep.Rows, row)
	}
	return rep
}

// Print writes a per-surface summary, every failing case, and the allowlist status.
func (r *Report) Print(w io.Writer) {
	type tally struct{ n, accept, reject, fail int }
	bySurface := map[string]*tally{}
	for _, row := range r.Rows {
		t := bySurface[row.Surface]
		if t == nil {
			t = &tally{}
			bySurface[row.Surface] = t
		}
		t.n++
		if row.Circuit != nil && row.Circuit.Accept {
			t.accept++
		} else {
			t.reject++
		}
		if len(row.Problems) > 0 {
			t.fail++
		}
	}
	surfaces := make([]string, 0, len(bySurface))
	for s := range bySurface {
		surfaces = append(surfaces, s)
	}
	sort.Strings(surfaces)
	oracle := "predicted RISC0 verdicts (Phase 1; no RISC0 oracle run)"
	if r.HaveRISC0 {
		oracle = "RISC0 verifier verdicts"
	}
	fmt.Fprintf(w, "differential: circuit vs %s\n", oracle)
	fmt.Fprintf(w, "%-22s %5s %7s %7s %5s\n", "surface", "cases", "accept", "reject", "FAIL")
	for _, s := range surfaces {
		t := bySurface[s]
		fmt.Fprintf(w, "%-22s %5d %7d %7d %5d\n", s, t.n, t.accept, t.reject, t.fail)
	}
	for _, row := range r.Rows {
		if len(row.Problems) == 0 {
			continue
		}
		fmt.Fprintf(w, "FAIL %s: %s\n", row.ID, strings.Join(row.Problems, "; "))
		if row.Circuit != nil && row.Circuit.Reason != "" {
			fmt.Fprintf(w, "     circuit: %s %s\n", row.Circuit.Stage, row.Circuit.Reason)
		}
		if row.RISC0 != nil && row.RISC0.Reason != "" {
			fmt.Fprintf(w, "     risc0:   %s %s\n", row.RISC0.Stage, row.RISC0.Reason)
		}
	}
	for _, d := range Allowlist {
		fmt.Fprintf(w, "pinned divergence %s (%s): %s\n", d.ID, d.Kind, d.Why)
	}
	fmt.Fprintf(w, "%d cases, %d failing\n", len(r.Rows), r.Failures)
}
