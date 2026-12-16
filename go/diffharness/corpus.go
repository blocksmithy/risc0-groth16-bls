package diffharness

import (
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
)

// Circuit stages at which a seal can be rejected.
const (
	StageStatement = "statement" // statement -> public inputs (a control id >= r has no Fr encoding)
	StageAssign    = "assign"    // seal -> witness (length, po2, encoding canonicality)
	StageSolve     = "solve"     // the compiled R1CS is unsatisfiable for this witness
)

// Expectation is the predicted verdict for a case: Accept is the expected verdict of RISC0 and of
// the circuit (they must agree, see the allowlist in differ.go), Stage where the circuit is
// expected to reject. It is a prediction from the spec; the RISC0 oracle is the authority.
type Expectation struct {
	Accept bool   `json:"accept"`
	Stage  string `json:"circuit_stage,omitempty"`
}

// Case is one corpus entry. Statement, if set, replaces the default statement for this case.
type Case struct {
	ID          string      `json:"id"`
	Surface     string      `json:"surface"`
	Description string      `json:"description"`
	Expect      Expectation `json:"expect"`
	Statement   *Statement  `json:"statement,omitempty"`
	Seal        []uint32    `json:"-"`
}

func withClaim(h string) Statement       { s := DefaultStatement; s.ClaimDigest = h; return s }
func withControlRoot(h string) Statement { s := DefaultStatement; s.ControlRoot = h; return s }
func withControlID(h string) Statement   { s := DefaultStatement; s.ControlID = h; return s }

// flipBit flips the lowest bit of byte i of a hex digest.
func flipBit(h string, i int) string {
	b, _ := hex.DecodeString(h)
	b[i] ^= 1
	return hex.EncodeToString(b)
}

// controlIDPlusR returns the 32-byte digest whose little-endian value is the control id's plus r.
func controlIDPlusR(h string) (string, error) {
	v, err := DigestToFr(h)
	if err != nil {
		return "", err
	}
	v.Add(v, blsR) // < 2r < 2^256
	be := v.FillBytes(make([]byte, 32))
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		be[i], be[j] = be[j], be[i]
	}
	return hex.EncodeToString(be), nil
}

// ExtraSeal is one additional valid seal (Phase 3), as listed in the extra.json written by
// tools/gen_extra_seals.sh.
type ExtraSeal struct {
	File        string `json:"file"`
	SHA256      string `json:"sha256"`
	ClaimDigest string `json:"claim_digest"`
}

// ExtraSet is extra.json.
type ExtraSet struct {
	ForkCommit string      `json:"fork_commit"`
	Generator  string      `json:"generator"`
	Seals      []ExtraSeal `json:"seals"`
}

// GenerateExtra builds the cases for one extra valid seal, with ids prefixed by tag: the seal under
// its own claim (both oracles must accept it), 16 seeded random value changes, 4 seeded encoding
// twins, and its claim with one bit flipped. The base keeps the full family (Generate); extra seals
// widen the accept side, so they get a lighter set to keep `make diff` fast.
func GenerateExtra(tag string, seed uint64, base []uint32, claimDigest string) ([]Case, error) {
	if err := checkCanonical(base); err != nil {
		return nil, fmt.Errorf("%s: %w", tag, err)
	}
	st := withClaim(claimDigest)
	if _, err := StatementPublics(st); err != nil {
		return nil, fmt.Errorf("%s: %w", tag, err)
	}
	var cases []Case
	add := func(id, surface, desc string, e Expectation, s []uint32, stmt Statement) {
		cases = append(cases, Case{ID: tag + "/" + id, Surface: surface, Description: desc, Expect: e,
			Statement: &stmt, Seal: s})
	}
	add("positive", "positive", "extra valid seal ("+tag+"), unchanged", acceptBoth, clone(base), st)
	add("statement/claim-first-bit", "statement", "its claim digest, lowest bit of byte 0 flipped",
		rejectSolve, clone(base), withClaim(flipBit(claimDigest, 0)))
	rng := rand.New(rand.NewPCG(seed, seed^0xffff))
	pick := func() int {
		i := po2Word
		for i == po2Word {
			i = rng.IntN(SealWords)
		}
		return i
	}
	for n := 0; n < 16; n++ {
		i := pick()
		s, err := bump(base, i)
		if err != nil {
			return nil, err
		}
		add(fmt.Sprintf("random/%02d-w%05d", n, i), "random",
			fmt.Sprintf("value containing word %d changed (canonical)", i), rejectSolve, s, st)
	}
	for n := 0; n < 4; n++ {
		i := pick()
		s, err := encodingTwin(base, i)
		if err != nil {
			return nil, err
		}
		add(fmt.Sprintf("twin/%02d-w%05d", n, i), "twin",
			fmt.Sprintf("value containing word %d given a non-canonical encoding", i), rejectAssign, s, st)
	}
	return cases, nil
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

	// Statement: the unchanged seal judged against a wrong statement. Both must reject; the circuit
	// at solve (BindClaim), except a control id with no Fr encoding, which a relying party cannot
	// even express as a public input.
	plusR, err := controlIDPlusR(ControlID)
	if err != nil {
		return nil, err
	}
	for _, s := range []struct {
		id, desc string
		st       Statement
		e        Expectation
	}{
		{"claim-first-bit", "claim digest, lowest bit of byte 0 flipped",
			withClaim(flipBit(ClaimDigest, 0)), rejectSolve},
		{"claim-last-bit", "claim digest, lowest bit of byte 31 flipped",
			withClaim(flipBit(ClaimDigest, 31)), rejectSolve},
		{"claim-halves-swapped", "claim digest with its 16-byte halves swapped",
			withClaim(ClaimDigest[32:] + ClaimDigest[:32]), rejectSolve},
		{"claim-v3.0.5-seal", "claim digest of the v3.0.5 fixture seal",
			withClaim("ebab934ddc79d3601d84192a471489b1dbc920753cc2a805fa274c801e4bf838"), rejectSolve},
		{"control-root-v3.0.5", "risc0 v3.0.5 ALLOWED_CONTROL_ROOT",
			withControlRoot("a54dc85ac99f851c92d7c96d7318af41dbe7c0194edfcc37eb4d422a998c1f56"), rejectSolve},
		{"control-root-first-bit", "control root, lowest bit of byte 0 flipped",
			withControlRoot(flipBit(ControlRoot, 0)), rejectSolve},
		{"control-id-v3.0.5", "risc0 v3.0.5 BLS_IDENTITY_CONTROL_ID",
			withControlID("5b53e73e4d7c7a440567053460d07f582c62b6b9dafd1cb6e116092068409368"), rejectSolve},
		{"claim-v3.1.0-seal", "claim digest of the v3.1.0 fixture seal",
			withClaim("c6fa1f400c3a610f31cefbad06493e283ff6c1b50fc6fb9d526be2bc70e94e7f"), rejectSolve},
		{"control-root-v3.1.0", "risc0 v3.1.0 ALLOWED_CONTROL_ROOT (GHSA-2hwm-f3w3-mqh4)",
			withControlRoot("e6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d"), rejectSolve},
		{"control-id-v3.1.0", "risc0 v3.1.0 BLS_IDENTITY_CONTROL_ID (GHSA-2hwm-f3w3-mqh4)",
			withControlID("acb4279b0e36f4c80040b8f019ebf13b751b6afeede44e5d320dbd3811e8070d"), rejectSolve},
		{"control-id-bn254", "risc0 v3.2.0 BN254_IDENTITY_CONTROL_ID (the other identity program)",
			withControlID("1b90cf3d85c89ffd1c5f66fa9749337ac1993615888ba7f92b0cb59a01369706"), rejectSolve},
		{"control-id-plus-r", "BLS identity control id + r: other bytes, same value mod r",
			withControlID(plusR), Expectation{Stage: StageStatement}},
	} {
		st := s.st
		cases = append(cases, Case{ID: "statement/" + s.id, Surface: "statement", Description: s.desc,
			Expect: s.e, Statement: &st, Seal: clone(base)})
	}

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
