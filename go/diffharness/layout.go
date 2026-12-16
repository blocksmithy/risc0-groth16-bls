// Package diffharness is the accept/reject differential between the in-circuit verifier and the
// RISC0 Rust verifier (DIFFERENTIAL_HARNESS.md). It generates a deterministic corpus of seals from the
// committed identity_bls seal, runs the circuit oracle over it, and compares the circuit's verdicts
// with RISC0's (or, without the fork, with the predicted RISC0 verdict).
package diffharness

import "fmt"

// WordKind says how RISC0 reads a seal word: as a BabyBear field element (one word, Montgomery form,
// valid only if < P) or as part of an 8-word poseidon_bls digest (little-endian, valid only if < r).
type WordKind int

const (
	FieldWord WordKind = iota
	DigestWords
)

// Region is one contiguous part of the seal in RISC0's read order (zkp/src/verify/mod.rs verify and
// fri.rs fri_verify, recursion circuit at po2 = 18). For digest regions Len counts words (8 per
// digest).
type Region struct {
	Name string
	Off  int
	Len  int
	Kind WordKind
}

// Layout constants of the identity_bls seal (recursion circuit, po2 = 18, 50 queries). They are
// derived here from RISC0's read order on purpose, independently of go/stark/seal.go; TestLayout
// cross-checks the two.
const (
	nGlobals     = 33 // 32 output elements + the po2 word
	po2Word      = 32
	topDigests   = 32 // Merkle top row of every group and FRI round
	nUCoeffWords = 659 * 4
	nFinalWords  = 256
	nQueries     = 50
	SealWords    = 55667
)

var (
	mainGroups = [4]struct {
		name string
		cols int
	}{{"accum", 12}, {"code", 23}, {"data", 128}, {"check", 16}}
	mainPathDigests = 15
	friColWords     = 64
	friPathDigests  = [3]int{11, 7, 3}
)

// PrefixRegions returns the seal prefix (everything before the query openings) in read order.
func PrefixRegions() []Region {
	var rs []Region
	off := 0
	add := func(name string, n int, k WordKind) {
		rs = append(rs, Region{Name: name, Off: off, Len: n, Kind: k})
		off += n
	}
	add("globals", nGlobals, FieldWord)
	// verify::verify commits the code group, then data; accum and check follow their mixes.
	for _, g := range []string{"code", "data", "accum", "check"} {
		add(g+"-top", topDigests*8, DigestWords)
	}
	add("u-coeffs", nUCoeffWords, FieldWord)
	for r := 0; r < 3; r++ {
		add(fmt.Sprintf("fri%d-top", r), topDigests*8, DigestWords)
	}
	add("final", nFinalWords, FieldWord)
	return rs
}

// QueryStart is the word offset of the first query opening; QueryWords the size of one.
func QueryStart() int {
	rs := PrefixRegions()
	last := rs[len(rs)-1]
	return last.Off + last.Len
}

// QueryRegions returns query q's openings in read order: per main group (accum, code, data, check)
// the leaf row then its Merkle path, then per FRI round the 64-element leaf then its path.
func QueryRegions(q int) []Region {
	var rs []Region
	off := QueryStart() + q*QueryWords()
	add := func(name string, n int, k WordKind) {
		rs = append(rs, Region{Name: fmt.Sprintf("q%d-%s", q, name), Off: off, Len: n, Kind: k})
		off += n
	}
	for _, g := range mainGroups {
		add(g.name+"-leaf", g.cols, FieldWord)
		add(g.name+"-path", mainPathDigests*8, DigestWords)
	}
	for r := 0; r < 3; r++ {
		add(fmt.Sprintf("fri%d-leaf", r), friColWords, FieldWord)
		add(fmt.Sprintf("fri%d-path", r), friPathDigests[r]*8, DigestWords)
	}
	return rs
}

// QueryWords is the size of one query opening in words.
func QueryWords() int {
	n := 0
	for _, g := range mainGroups {
		n += g.cols + mainPathDigests*8
	}
	for r := 0; r < 3; r++ {
		n += friColWords + friPathDigests[r]*8
	}
	return n
}

// AllRegions returns every region of the seal in read order (prefix, then the 50 query openings).
func AllRegions() []Region {
	rs := PrefixRegions()
	for q := 0; q < nQueries; q++ {
		rs = append(rs, QueryRegions(q)...)
	}
	return rs
}

var allRegions = AllRegions()

// kindAt returns the word kind and the start of the containing digest (for digest words) of seal
// word i, or an error outside the seal.
func kindAt(i int) (WordKind, int, error) {
	for _, r := range allRegions {
		if i >= r.Off && i < r.Off+r.Len {
			if r.Kind == DigestWords {
				return DigestWords, r.Off + (i-r.Off)/8*8, nil
			}
			return FieldWord, i, nil
		}
	}
	return 0, 0, fmt.Errorf("word %d outside the seal layout", i)
}
