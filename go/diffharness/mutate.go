package diffharness

import (
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
)

// BabyBear P (RISC0 core/src/field/baby_bear.rs) and BLS12-381 r (the poseidon_bls digest field).
var (
	babyBearP = uint64(2013265921)
	blsR      = ecc.BLS12_381.ScalarField()
)

func clone(s []uint32) []uint32 { return append([]uint32(nil), s...) }

// digestValue reads the 8 words at d as the little-endian 256-bit integer RISC0 checks against r.
func digestValue(s []uint32, d int) *big.Int {
	v := new(big.Int)
	for i := 7; i >= 0; i-- {
		v.Lsh(v, 32)
		v.Or(v, new(big.Int).SetUint64(uint64(s[d+i])))
	}
	return v
}

func setDigestValue(s []uint32, d int, v *big.Int) {
	mask := new(big.Int).SetUint64(0xffffffff)
	t := new(big.Int).Set(v)
	for i := 0; i < 8; i++ {
		s[d+i] = uint32(new(big.Int).And(t, mask).Uint64())
		t.Rsh(t, 32)
	}
}

// bump changes the value at word i (a field element, or the digest containing i) to a different
// value whose encoding is still canonical, so any rejection must come from the proof checks, not
// from the encoding checks.
func bump(base []uint32, i int) ([]uint32, error) {
	k, d, err := kindAt(i)
	if err != nil {
		return nil, err
	}
	s := clone(base)
	if k == FieldWord {
		w := uint64(s[i]) + 1
		if w >= babyBearP {
			w = 0
		}
		s[i] = uint32(w)
		return s, nil
	}
	v := digestValue(s, d)
	nv := new(big.Int).Add(v, big.NewInt(1))
	if nv.Cmp(blsR) >= 0 {
		nv.Sub(v, big.NewInt(1))
	}
	setDigestValue(s, d, nv)
	return s, nil
}

// encodingTwin keeps the value at word i but makes its encoding non-canonical: a field word w
// becomes w + P (same residue mod P), a digest v becomes v + r (same Fr value). RISC0 rejects both
// at its read boundary (CheckedBitPattern, is_digest_valid).
func encodingTwin(base []uint32, i int) ([]uint32, error) {
	k, d, err := kindAt(i)
	if err != nil {
		return nil, err
	}
	s := clone(base)
	if k == FieldWord {
		if uint64(s[i]) >= babyBearP {
			return nil, fmt.Errorf("word %d is already non-canonical", i)
		}
		s[i] += uint32(babyBearP) // w < P < 2^31, so w + P < 2^32: no overflow
		return s, nil
	}
	v := digestValue(s, d)
	if v.Cmp(blsR) >= 0 {
		return nil, fmt.Errorf("digest at word %d is already non-canonical", d)
	}
	setDigestValue(s, d, new(big.Int).Add(v, blsR)) // v + r < 2r < 2^256
	return s, nil
}

// checkCanonical verifies that every word of a full-length seal has a canonical encoding.
func checkCanonical(s []uint32) error {
	if len(s) != SealWords {
		return fmt.Errorf("seal has %d words, expected %d", len(s), SealWords)
	}
	for i := 0; i < len(s); {
		k, d, err := kindAt(i)
		if err != nil {
			return err
		}
		if k == FieldWord {
			if uint64(s[i]) >= babyBearP {
				return fmt.Errorf("field word %d is non-canonical", i)
			}
			i++
			continue
		}
		if digestValue(s, d).Cmp(blsR) >= 0 {
			return fmt.Errorf("digest at word %d is non-canonical", d)
		}
		i = d + 8
	}
	return nil
}
