package stark

import (
	"encoding/binary"
	"math/big"
	"testing"
)

// TestParseRejectsNonCanonicalSealWords is the single-mutation negative suite for the seal-encoding
// canonicality RISC0 enforces at its read boundary (see fieldWord/digestWords in seal.go):
//
//   - a field-element word >= P is rejected (RISC0 read_field_elem_slice -> CheckedBitPattern);
//   - a digest whose little-endian value is >= r is rejected (RISC0 merkle.rs is_digest_valid).
//
// Each mutation hits one representative position per seal region (globals, U-coeffs, final coeffs,
// main/FRI leaves, group/FRI tops, main/FRI Merkle paths) in the first and last query. The boundary
// values P-1 and r-1 are canonical and must still be accepted by the parser - so the check neither
// under- nor over-rejects relative to RISC0's encoding rule.
func TestParseRejectsNonCanonicalSealWords(t *testing.T) {
	good := readSeal(t)
	if len(good) != sealWordsPo2_18 {
		t.Skipf("seal.bin is %d words, expected %d", len(good), sealWordsPo2_18)
	}
	if _, err := ParsePrefix(good); err != nil {
		t.Fatalf("real seal prefix rejected: %v", err)
	}
	if _, err := ParseQueries(good); err != nil {
		t.Fatalf("real seal queries rejected: %v", err)
	}

	pWord := uint32(babyBearP.Uint64())

	// r and r-1 as 8 little-endian u32 words (the seal's digest encoding).
	toWords := func(v *big.Int) []uint32 {
		var be [32]byte
		v.FillBytes(be[:])
		var le [32]byte
		for i := range be {
			le[i] = be[31-i]
		}
		w := make([]uint32, 8)
		for i := range w {
			w[i] = binary.LittleEndian.Uint32(le[4*i:])
		}
		return w
	}
	rWords := toWords(blsFrModulus)
	rMinus1Words := toWords(new(big.Int).Sub(blsFrModulus, big.NewInt(1)))
	onesWords := []uint32{^uint32(0), ^uint32(0), ^uint32(0), ^uint32(0), ^uint32(0), ^uint32(0), ^uint32(0), ^uint32(0)}

	// Region offsets, from the parser's own layout constants.
	uStart := nGlobals + 4*topWords
	friTopStart := uStart + nUCoeffs
	finalStart := friTopStart + nFriRound*topWords
	if finalStart+nFinal != queryStart {
		t.Fatalf("layout constants inconsistent: final ends at %d, queries start at %d", finalStart+nFinal, queryStart)
	}
	lastQ := queryStart + 49*queryWords
	// Within a query: 4 x (main leaf, 15-digest path), then 3 x (64-elem FRI leaf, FRI path).
	mainOff := func(g int) int { // offset of main-group g's leaf within a query
		o := 0
		for k := 0; k < g; k++ {
			o += mainCols[k] + mainPath*8
		}
		return o
	}
	friOff := func(r int) int { // offset of FRI round r's leaf within a query
		o := mainOff(4)
		for k := 0; k < r; k++ {
			o += friCol + friPath[k]*8
		}
		return o
	}

	type pos struct {
		name   string
		at     int
		digest bool
		prefix bool // true: covered by ParsePrefix, false: by ParseQueries
	}
	positions := []pos{
		{"global[0]", 0, false, true},
		{"U-coeff[0]", uStart, false, true},
		{"final[255]", finalStart + nFinal - 1, false, true},
		{"query0 accum leaf[0]", queryStart + mainOff(0), false, false},
		{"query49 FRI2 leaf[63]", lastQ + friOff(2) + friCol - 1, false, false},
		{"code top[0]", nGlobals, true, true},
		{"check top[31]", nGlobals + 3*topWords + 31*8, true, true},
		{"FRI2 top[0]", friTopStart + 2*topWords, true, true},
		{"query0 accum path[0]", queryStart + mainOff(0) + mainCols[0], true, false},
		{"query49 FRI2 path[last]", lastQ + friOff(2) + friCol + (friPath[2]-1)*8, true, false},
	}

	parse := func(s []uint32, prefix bool) error {
		if prefix {
			_, err := ParsePrefix(s)
			return err
		}
		_, err := ParseQueries(s)
		return err
	}
	mutate := func(at int, words []uint32) []uint32 {
		s := append([]uint32{}, good...)
		copy(s[at:at+len(words)], words)
		return s
	}

	for _, p := range positions {
		var bad [][]uint32
		var boundary []uint32
		if p.digest {
			bad = [][]uint32{rWords, onesWords}
			boundary = rMinus1Words
		} else {
			bad = [][]uint32{{pWord}, {^uint32(0)}}
			boundary = []uint32{pWord - 1}
		}
		t.Run(p.name, func(t *testing.T) {
			for _, w := range bad {
				s := mutate(p.at, w)
				if err := parse(s, p.prefix); err == nil {
					t.Fatalf("non-canonical %v at word %d accepted by the parser", w, p.at)
				}
				if _, err := AssignReceipt(s, 50); err == nil {
					t.Fatalf("non-canonical %v at word %d accepted by AssignReceipt", w, p.at)
				}
			}
			if err := parse(mutate(p.at, boundary), p.prefix); err != nil {
				t.Fatalf("canonical boundary value at word %d rejected: %v", p.at, err)
			}
		})
	}
}
