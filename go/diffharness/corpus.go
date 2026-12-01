package diffharness

import (
	"fmt"
	"math/rand/v2"
	"strings"
)

// Circuit stages at which a seal can be rejected.
const (
	StageAssign = "assign" // seal -> witness (length, po2, encoding canonicality)
	StageSolve  = "solve"  // the compiled R1CS is unsatisfiable for this witness
)

// Expectation is the predicted verdict for a case: Accept is the expected verdict of RISC0 and of
// the circuit (they must agree, see the allowlist in differ.go), Stage where the circuit is
// expected to reject. It is a prediction from the spec; the RISC0 oracle is the authority.
type Expectation struct {
	Accept bool   `json:"accept"`
	Stage  string `json:"circuit_stage,omitempty"`
}

// Case is one corpus entry.
type Case struct {
	ID          string      `json:"id"`
	Surface     string      `json:"surface"`
	Description string      `json:"description"`
	Expect      Expectation `json:"expect"`
	Seal        []uint32    `json:"-"`
}

// randomSeed fixes the seeded random family; changing it changes the corpus.
const randomSeed = 0x5eed_d1ff

var (
	acceptBoth   = Expectation{Accept: true}
	rejectAssign = Expectation{Stage: StageAssign}
	rejectSolve  = Expectation{Stage: StageSolve}
)

// Generate builds the corpus from the base seal, which must be a full-length, canonically encoded
// seal (the committed seal.bin, accepted by RISC0). The output is deterministic.
func Generate(base []uint32) ([]Case, error) {
	if err := checkCanonical(base); err != nil {
		return nil, fmt.Errorf("base seal: %w", err)
	}
	var cases []Case
	var gerr error
	add := func(id, surface, desc string, e Expectation, s []uint32, err error) {
		if err != nil && gerr == nil {
			gerr = fmt.Errorf("case %s: %w", id, err)
		}
		cases = append(cases, Case{ID: id, Surface: surface, Description: desc, Expect: e, Seal: s})
	}

	// The load-bearing positive.
	add("positive/base", "positive", "the committed seal, unchanged", acceptBoth, clone(base), nil)

	// Length. RISC0 reads exactly the layout and rejects trailing data (read_iop verify_complete).
	add("length/truncate-1", "length", "last word removed", rejectAssign, clone(base[:len(base)-1]), nil)
	add("length/append-1", "length", "one zero word appended", rejectAssign, append(clone(base), 0), nil)
	add("length/drop-last-query", "length", "last query opening removed",
		rejectAssign, clone(base[:len(base)-QueryWords()]), nil)
	add("length/empty", "length", "empty seal", rejectAssign, []uint32{}, nil)

	// The po2 word (globals[32], read raw). identity_bls seals are always po2 = 18; any other value
	// with this length cannot be a valid seal for RISC0 either.
	for _, v := range []uint32{0, 17, 19} {
		s := clone(base)
		s[po2Word] = v
		add(fmt.Sprintf("po2/%d", v), "po2", fmt.Sprintf("committed po2 set to %d", v), rejectAssign, s, nil)
	}

	// Globals: the control root (even words 0..14, odd words are padding) and the claim digest
	// halves (16..31). Every global is committed to the transcript.
	for _, g := range []struct {
		i    int
		what string
	}{{0, "control-root word"}, {1, "control-root padding word"}, {14, "last control-root word"},
		{16, "claim-digest low half"}, {17, "claim-digest high half"}, {31, "last claim-digest half"}} {
		s, err := bump(base, g.i)
		add(fmt.Sprintf("globals/g%d/bump", g.i), "globals", g.what+" changed (canonical)", rejectSolve, s, err)
	}
	for _, i := range []int{0, 16} {
		s, err := encodingTwin(base, i)
		add(fmt.Sprintf("globals/g%d/twin", i), "globals",
			fmt.Sprintf("globals[%d] encoded as w + P (same value)", i), rejectAssign, s, err)
	}

	// Every other prefix region: first and last element changed, first element encoding twin.
	for _, r := range PrefixRegions()[1:] {
		elem := 1
		if r.Kind == DigestWords {
			elem = 8
		}
		first, last := r.Off, r.Off+r.Len-elem
		s, err := bump(base, first)
		add("prefix/"+r.Name+"/bump-first", r.Name, "first element changed (canonical)", rejectSolve, s, err)
		s, err = bump(base, last)
		add("prefix/"+r.Name+"/bump-last", r.Name, "last element changed (canonical)", rejectSolve, s, err)
		s, err = encodingTwin(base, first)
		add("prefix/"+r.Name+"/twin-first", r.Name, "first element given a non-canonical encoding",
			rejectAssign, s, err)
		if r.Name == "u-coeffs" {
			s, err = bump(base, r.Off+r.Len/2)
			add("prefix/u-coeffs/bump-mid", r.Name, "middle coefficient changed (canonical)", rejectSolve, s, err)
		}
	}

	// Query openings: the first and last query, every region; the first query's encodings; two
	// regions of a middle query.
	for _, q := range []int{0, nQueries - 1} {
		for _, r := range QueryRegions(q) {
			surface := "query-" + strings.SplitN(r.Name, "-", 2)[1]
			s, err := bump(base, r.Off)
			add("query/"+r.Name+"/bump-first", surface, "first element changed (canonical)", rejectSolve, s, err)
			if q == 0 {
				s, err = encodingTwin(base, r.Off)
				add("query/"+r.Name+"/twin-first", surface, "first element given a non-canonical encoding",
					rejectAssign, s, err)
			}
		}
	}
	for _, r := range QueryRegions(25) {
		if r.Name == "q25-data-leaf" || r.Name == "q25-fri2-path" {
			surface := "query-" + strings.SplitN(r.Name, "-", 2)[1]
			s, err := bump(base, r.Off+r.Len-1)
			add("query/"+r.Name+"/bump-last", surface, "last word changed (canonical)", rejectSolve, s, err)
		}
	}

	// Structure: query openings moved between positions (positions come from the transcript).
	qs, qw := QueryStart(), QueryWords()
	swapped := clone(base)
	copy(swapped[qs:qs+qw], base[qs+qw:qs+2*qw])
	copy(swapped[qs+qw:qs+2*qw], base[qs:qs+qw])
	add("structure/swap-q0-q1", "structure", "openings of queries 0 and 1 swapped", rejectSolve, swapped, nil)
	dup := clone(base)
	copy(dup[qs+qw:qs+2*qw], base[qs:qs+qw])
	add("structure/dup-q0-into-q1", "structure", "opening of query 0 also used for query 1", rejectSolve, dup, nil)

	// Seeded random single-word changes anywhere except the po2 word.
	rng := rand.New(rand.NewPCG(randomSeed, randomSeed^0xffff))
	for n := 0; n < 16; n++ {
		i := po2Word
		for i == po2Word {
			i = rng.IntN(SealWords)
		}
		s, err := bump(base, i)
		add(fmt.Sprintf("random/%02d-w%05d", n, i), "random",
			fmt.Sprintf("value containing word %d changed (canonical)", i), rejectSolve, s, err)
	}

	if gerr != nil {
		return nil, gerr
	}
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.ID] {
			return nil, fmt.Errorf("duplicate case id %s", c.ID)
		}
		seen[c.ID] = true
	}
	return cases, nil
}
