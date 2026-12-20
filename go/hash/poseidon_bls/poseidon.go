// Package poseidon_bls implements, in-circuit over BLS12-381 Fr, the original
// Poseidon permutation (t=3, S-box x^5, 4 full / 57 partial / 4 full rounds) that the
// risc0 `poseidon_bls` hash suite uses for an identity_bls recursion seal. Because both
// sides share the canonical hadeshash constants (see consts.go), the in-circuit hashing
// matches the seal hashing byte-for-byte. Validated against the published known-answer
// vector perm([0,1,2]); see poseidon_test.go.
package poseidon_bls

import (
	"math/big"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
)

type (
	vec [Cells]*big.Int
	mat [Cells]vec
)

var (
	roundConstants [RoundsHalfFull + RoundsPartial + RoundsHalfFull]vec
	mds            mat
	partialRounds  [RoundsPartial]partialRound
	afterPartial   mat // A_57 below
	parseOnce      sync.Once
)

// partialRound is one partial round in sparse form: with y = t[0]^5,
//
//	t'[0] = row[0]·y + row[1]·t[1] + row[2]·t[2] + next[0]
//	t'[j] = col[j]·y + t[j] + next[j]            (j = 1, 2)
type partialRound struct{ row, col, next vec }

func parseConsts() {
	parseOnce.Do(func() {
		parse := func(s string) *big.Int {
			v, ok := new(big.Int).SetString(s, 10)
			if !ok {
				panic("poseidon_bls: bad constant " + s)
			}
			return v
		}
		if len(roundConstantsDec) != len(roundConstants)*Cells || len(mdsDec) != Cells*Cells {
			panic("poseidon_bls: constant tables have the wrong length")
		}
		for i, s := range roundConstantsDec {
			roundConstants[i/Cells][i%Cells] = parse(s)
		}
		for i, s := range mdsDec {
			mds[i/Cells][i%Cells] = parse(s)
		}
		derivePartialRounds()
	})
}

// derivePartialRounds rewrites the 57 partial rounds so that each needs a sparse matrix only. This is the
// usual Poseidon optimization, computed here from the original constants, so there is no second table.
//
// A partial round maps s to M·S(s + c), where S applies x^5 to cell 0 only. Write s = A·t with
// A = diag(1, Â) (A_0 = identity). Then
//
//  1. s + c = A·(t + A⁻¹c), and S(A·u) = A·S(u), because A neither changes cell 0 nor uses it in the
//     other cells;
//  2. so the round gives M·A·S(t + A⁻¹c). Let B = M·A = [[b00, b0], [b1, B̂]]. With A' = diag(1, B̂),
//     B = A'·[[b00, b0], [B̂⁻¹·b1, I]] by block multiplication;
//  3. so the next state is A'·t' with t' = [[b00, b0], [B̂⁻¹·b1, I]]·S(t + A⁻¹c): the sparse form above.
//
// After the last partial round s = A_57·t. The constants A⁻¹c of round i+1 are added in round i (next).
// TestPermuteMatchesOriginalRounds compares the result with the original dense rounds.
func derivePartialRounds() {
	r := ecc.BLS12_381.ScalarField()
	a := mat{{big.NewInt(1), big.NewInt(0), big.NewInt(0)}, {big.NewInt(0), big.NewInt(1), big.NewInt(0)},
		{big.NewInt(0), big.NewInt(0), big.NewInt(1)}}
	for i := range partialRounds {
		b := matMul(mds, a, r)
		inv := invLower(b, r)
		p := &partialRounds[i]
		p.row = b[0]
		p.col = matVec(inv, vec{big.NewInt(0), b[1][0], b[2][0]}, r)
		a = mat{{big.NewInt(1), big.NewInt(0), big.NewInt(0)}, {big.NewInt(0), b[1][1], b[1][2]}, {big.NewInt(0), b[2][1], b[2][2]}}
		c := roundConstants[RoundsHalfFull+i+1]
		if i == RoundsPartial-1 {
			// The next round is a full one. Its constants for cells 1 and 2 are added after A_57.
			p.next = vec{c[0], big.NewInt(0), big.NewInt(0)}
		} else {
			p.next = matVec(inv, c, r)
		}
	}
	afterPartial = a
}

func matMul(x, y mat, r *big.Int) (z mat) {
	for i := range z {
		for j := range z[i] {
			z[i][j] = new(big.Int)
			for k := 0; k < Cells; k++ {
				z[i][j].Add(z[i][j], new(big.Int).Mul(x[i][k], y[k][j]))
			}
			z[i][j].Mod(z[i][j], r)
		}
	}
	return
}

func matVec(x mat, v vec, r *big.Int) (z vec) {
	for i := range z {
		z[i] = new(big.Int)
		for k := 0; k < Cells; k++ {
			z[i].Add(z[i], new(big.Int).Mul(x[i][k], v[k]))
		}
		z[i].Mod(z[i], r)
	}
	return
}

// invLower returns diag(1, B̂⁻¹) for the lower right 2x2 block B̂ of b.
func invLower(b mat, r *big.Int) mat {
	det := new(big.Int).Mul(b[1][1], b[2][2])
	det.Sub(det, new(big.Int).Mul(b[1][2], b[2][1]))
	inv := new(big.Int).ModInverse(det.Mod(det, r), r)
	if inv == nil {
		panic("poseidon_bls: the lower block of the mixing matrix is singular")
	}
	m := func(x *big.Int, sign int64) *big.Int {
		y := new(big.Int).Mul(x, inv)
		return y.Mul(y, big.NewInt(sign)).Mod(y, r)
	}
	return mat{{big.NewInt(1), big.NewInt(0), big.NewInt(0)},
		{big.NewInt(0), m(b[2][2], 1), m(b[1][2], -1)}, {big.NewInt(0), m(b[2][1], -1), m(b[1][1], 1)}}
}

// sbox computes x^5 (3 multiplications), matching risc0 poseidon_bls/mod.rs.
func sbox(api frontend.API, x frontend.Variable) frontend.Variable {
	x2 := api.Mul(x, x)
	x4 := api.Mul(x2, x2)
	return api.Mul(x4, x)
}

// fullRound computes M·x^5 + next. The constants of the round itself are already in x; those of the next
// round are part of the linear combination, where they cost nothing.
func fullRound(api frontend.API, x [Cells]frontend.Variable, next vec) [Cells]frontend.Variable {
	for i := range x {
		x[i] = sbox(api, x[i])
	}
	return linear(api, mds, x, next)
}

// linear computes m·x + c.
func linear(api frontend.API, m mat, x [Cells]frontend.Variable, c vec) (out [Cells]frontend.Variable) {
	for i := range out {
		out[i] = api.Add(api.Mul(m[i][0], x[0]), api.Mul(m[i][1], x[1]), api.Mul(m[i][2], x[2]), c[i])
	}
	return
}

// Permute applies the Poseidon permutation to a width-Cells state over the native
// (BLS12-381 Fr) field and returns the result.
func Permute(api frontend.API, in [Cells]frontend.Variable) [Cells]frontend.Variable {
	parseConsts()
	zero := vec{big.NewInt(0), big.NewInt(0), big.NewInt(0)}
	s := in
	for i := range s {
		s[i] = api.Add(s[i], roundConstants[0][i])
	}
	for r := 0; r < RoundsHalfFull; r++ {
		s = fullRound(api, s, roundConstants[r+1])
	}
	for i := range partialRounds {
		p := &partialRounds[i]
		y := sbox(api, s[0])
		s = [Cells]frontend.Variable{
			api.Add(api.Mul(p.row[0], y), api.Mul(p.row[1], s[1]), api.Mul(p.row[2], s[2]), p.next[0]),
			api.Add(api.Mul(p.col[1], y), s[1], p.next[1]),
			api.Add(api.Mul(p.col[2], y), s[2], p.next[2]),
		}
	}
	first := RoundsHalfFull + RoundsPartial
	s = linear(api, afterPartial, s, vec{big.NewInt(0), roundConstants[first][1], roundConstants[first][2]})
	for r := first; r < first+RoundsHalfFull; r++ {
		next := zero
		if r+1 < len(roundConstants) {
			next = roundConstants[r+1]
		}
		s = fullRound(api, s, next)
	}
	return s
}
