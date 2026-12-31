package stark

import (
	"math/big"

	bb "github.com/blocksmithy/risc0-groth16-bls/go/field/babybear"
)

// friBackOne is ROU_REV[po2] for the recursion po2=18 (= back_one in verify/mod.rs:326). Validated
// against the armed VV_BACKONE dump for the real seal. risc0 core/src/field/baby_bear.rs ROU_REV[18].
var friBackOne = big.NewInt(1525739923)

// CoeffUFromUCoeffs groups the flat U-coefficient base elements (parsed from the seal prefix,
// canonical BabyBear) into 659 Fp4 coeff_u elements: coeff_u[k] = (u[4k], u[4k+1], u[4k+2], u[4k+3]).
// RISC0 reads coeff_u via read_field_elem_slice::<ExtElem>, i.e. 4 consecutive base words per ext.
func CoeffUFromUCoeffs(f *bb.Field, uCoeffs []*bb.Elem) []bb.E4 {
	n := len(uCoeffs) / 4
	out := make([]bb.E4, n)
	for k := 0; k < n; k++ {
		out[k] = f.E4From(uCoeffs[4*k], uCoeffs[4*k+1], uCoeffs[4*k+2], uCoeffs[4*k+3])
	}
	return out
}

// EvalU converts the U coefficients (coeff_u, the first tap_size=643 of the 659 read from the seal)
// into evaluation form: for each tap register and each of its `back` offsets, eval_u[flat] =
// poly_eval over that register's coefficient slice at x = z·back_one^back. Mirrors the eval_u loop
// in verify/mod.rs:337-346 (same values, different evaluation order - see below).
//
// Evaluation order. For a register with coefficients c_0..c_{n-1} and a back with constant
// k = back_one^back ∈ F_p:
//
//	poly_eval(c, z·k) = Σ_j c_j·(z·k)^j = Σ_j k^j · (c_j·z^j)
//
// (commutativity/associativity in Fp4; k ∈ F_p ⊂ Fp4). So the only variable×variable products are
// d_j = c_j·z^j, computed ONCE per register and shared by all n backs; each back then needs only
// multiplications by the compile-time constants k^j (computed exactly in Go). Σ n·(n-1) = 2,792
// Fp4 products under per-back Horner become 480 + 4 (powers of z). Equivalence with the per-back
// form is checked by TestOptimizedArithmeticMatchesOriginal and against RISC0's trace by
// TestEvalURealSeal.
func EvalU(f *bb.Field, coeffU []bb.E4, z bb.E4) []bb.E4 {
	// Precompute the distinct back_one^back scalar constants (backs ∈ {0,1,2,3,4,7,15,16,68}).
	powCache := map[int]*big.Int{}
	powOf := func(b int) *big.Int {
		if p, ok := powCache[b]; ok {
			return p
		}
		p := new(big.Int).Exp(friBackOne, big.NewInt(int64(b)), friP)
		powCache[b] = p
		return p
	}

	maxSize := 0
	for _, r := range tapsTable.Regs {
		if r.Size > maxSize {
			maxSize = r.Size
		}
	}
	zPow := make([]bb.E4, maxSize) // zPow[j] = z^j for j >= 1 (shared by all registers)
	if maxSize > 1 {
		zPow[1] = z
		for j := 2; j < maxSize; j++ {
			zPow[j] = f.E4Mul(zPow[j-1], z)
		}
	}

	evalU := make([]bb.E4, 0, tapsTable.TapSize)
	curPos := 0
	for _, r := range tapsTable.Regs {
		coeffs := coeffU[curPos : curPos+r.Size]
		d := make([]bb.E4, r.Size) // d_j = c_j·z^j, shared by all backs of this register
		d[0] = coeffs[0]
		for j := 1; j < r.Size; j++ {
			d[j] = f.E4Mul(coeffs[j], zPow[j])
		}
		for i := 0; i < r.Size; i++ {
			k := powOf(r.Backs[i])
			terms := []bb.E4{d[0]}
			kj := big.NewInt(1)
			for j := 1; j < r.Size; j++ {
				kj = new(big.Int).Mod(new(big.Int).Mul(kj, k), friP) // k^j mod p (exact, Go-side)
				terms = append(terms, f.E4ScalarMulConst(d[j], kj))
			}
			evalU = append(evalU, f.E4Sum(terms...))
		}
		curPos += r.Size
	}
	return evalU
}
