// Package babybear implements, in-circuit over BLS12-381 Fr, the RISC0 trace field
// BabyBear (p = 0x78000001) and its degree-4 extension Fp4 = F_p[X]/(X^4 + 11), used by
// the STARK verifier's FRI and DEEP-ALI layers. BabyBear elements use gnark's emulated
// field with the small-field optimization (modBits=31 < nativeBits-2), which auto-activates
// for emparams.BabyBear inside BLS12-381 Fr (~3 R1CS per mul).
//
// The Fp4 multiply mirrors risc0 core/src/field/baby_bear.rs:762-766 exactly.
package babybear

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/math/emulated/emparams"
)

// Base is the BabyBear base field (emparams.BabyBear has Modulus 0x78000001).
type Base = emparams.BabyBear

// Elem is a single emulated BabyBear element.
type Elem = emulated.Element[Base]

// Beta is the Fp4 irreducible-polynomial constant: Fp4 = F_p[X]/(X^4 + Beta), Beta = 11.
const Beta = 11

// negBeta = -Beta, the value of X^4 in the reduction (NBETA = p - Beta ≡ -Beta mod p).
//
// It is deliberately the NEGATIVE small constant, not the 31-bit representative p - Beta: gnark's
// MulConst(x, c) with c < 0 computes MulConst(Neg(x), -c) (std/math/emulated/field_mul.go,
// MulConst `case -1`), and Neg(x) = 0 - x, so the result is the same residue -Beta·x ≡ (p-Beta)·x
// (mod p). The difference is only gnark's overflow bookkeeping: Neg + MulConst(·,11) grow the lazy
// overflow by ~6 bits instead of 31, which keeps Fp4 product chains under gnark v0.16's 96-bit lazy
// cap and so avoids reductions (each now carrying per-quotient range checks). Equivalence is checked
// against the original p-Beta form by TestOptimizedArithmeticMatchesOriginal.
var negBeta = big.NewInt(-Beta)

func modulus() *big.Int { return Base{}.Modulus() }

// E4 is an Fp4 element a0 + a1*X + a2*X^2 + a3*X^3.
type E4 struct {
	C [4]*Elem
}

// Field bundles the emulated base field and provides BabyBear + Fp4 operations.
type Field struct {
	api     frontend.API
	f       *emulated.Field[Base]
	reduced map[*Elem]*Elem // results of earlier reductions, see reduce.go
}

// NewField constructs the BabyBear/Fp4 chip over the given gnark API.
func NewField(api frontend.API) (*Field, error) {
	f, err := emulated.NewField[Base](api)
	if err != nil {
		return nil, err
	}
	return &Field{api: api, f: f, reduced: make(map[*Elem]*Elem)}, nil
}

// --- base field ---

func (e *Field) Add(a, b *Elem) *Elem   { return e.add(a, b) }
func (e *Field) Sub(a, b *Elem) *Elem   { return e.sub(a, b) }
func (e *Field) Mul(a, b *Elem) *Elem   { return e.mul(a, b, 0) }
func (e *Field) Const(v uint64) *Elem   { x := emulated.ValueOf[Base](v); return &x }
func (e *Field) AssertEq(a, b *Elem)    { e.f.AssertIsEqual(a, b) }
func (e *Field) MulConst(a *Elem, c *big.Int) *Elem {
	return e.mulConst(a, c)
}

// --- Fp4 ---

// E4From builds an Fp4 element from four base elements.
func (e *Field) E4From(a0, a1, a2, a3 *Elem) E4 {
	return E4{C: [4]*Elem{a0, a1, a2, a3}}
}

func (e *Field) E4Add(a, b E4) E4 {
	return E4{C: [4]*Elem{
		e.add(a.C[0], b.C[0]),
		e.add(a.C[1], b.C[1]),
		e.add(a.C[2], b.C[2]),
		e.add(a.C[3], b.C[3]),
	}}
}

func (e *Field) E4Sub(a, b E4) E4 {
	return E4{C: [4]*Elem{
		e.sub(a.C[0], b.C[0]),
		e.sub(a.C[1], b.C[1]),
		e.sub(a.C[2], b.C[2]),
		e.sub(a.C[3], b.C[3]),
	}}
}

// nb multiplies by NBETA = -11 mod p (see negBeta for why the negative constant is used).
func (e *Field) nb(x *Elem) *Elem { return e.mulConst(x, negBeta) }

// E4Mul mirrors risc0 baby_bear.rs:762-766:
//
//	c0 = a0*b0 + NBETA*(a1*b3 + a2*b2 + a3*b1)
//	c1 = a0*b1 + a1*b0 + NBETA*(a2*b3 + a3*b2)
//	c2 = a0*b2 + a1*b1 + a2*b0 + NBETA*(a3*b3)
//	c3 = a0*b3 + a1*b2 + a2*b1 + a3*b0
func (e *Field) E4Mul(a, b E4) E4 {
	m := func(x, y *Elem) *Elem { return e.mul(x, y, productHeadroom) }
	add := e.sum
	a0, a1, a2, a3 := a.C[0], a.C[1], a.C[2], a.C[3]
	b0, b1, b2, b3 := b.C[0], b.C[1], b.C[2], b.C[3]

	c0 := add(m(a0, b0), e.nb(add(m(a1, b3), m(a2, b2), m(a3, b1))))
	c1 := add(m(a0, b1), m(a1, b0), e.nb(add(m(a2, b3), m(a3, b2))))
	c2 := add(m(a0, b2), m(a1, b1), m(a2, b0), e.nb(m(a3, b3)))
	c3 := add(m(a0, b3), m(a1, b2), m(a2, b1), m(a3, b0))
	return E4{C: [4]*Elem{c0, c1, c2, c3}}
}

func (e *Field) E4AssertEq(a, b E4) {
	for i := 0; i < 4; i++ {
		e.f.AssertIsEqual(a.C[i], b.C[i])
	}
}

// ConstBig returns an emulated BabyBear constant.
func (e *Field) ConstBig(c *big.Int) *Elem {
	x := emulated.ValueOf[Base](c)
	return &x
}

// Select returns x if b==1 else y (base field).
func (e *Field) Select(b frontend.Variable, x, y *Elem) *Elem {
	return e.f.Select(b, x, y)
}

// E4ScalarMulConst scales every Fp4 limb by a base-field constant.
func (e *Field) E4ScalarMulConst(a E4, c *big.Int) E4 {
	return E4{C: [4]*Elem{
		e.mulConst(a.C[0], c), e.mulConst(a.C[1], c),
		e.mulConst(a.C[2], c), e.mulConst(a.C[3], c),
	}}
}

// E4ScalarMul scales every Fp4 limb by a base-field element.
func (e *Field) E4ScalarMul(a E4, s *Elem) E4 {
	return E4{C: [4]*Elem{
		e.mul(a.C[0], s, 0), e.mul(a.C[1], s, 0),
		e.mul(a.C[2], s, 0), e.mul(a.C[3], s, 0),
	}}
}

func (e *Field) E4One() E4 {
	return e.E4From(e.Const(1), e.Const(0), e.Const(0), e.Const(0))
}

func (e *Field) E4Zero() E4 {
	return e.E4From(e.Const(0), e.Const(0), e.Const(0), e.Const(0))
}

// fp4InvHint computes the Fp4 inverse off-circuit (ported from risc0 baby_bear.rs:460-492).
// Correctness is enforced in-circuit by the a*inv==1 constraint in E4Inv, so the hint need
// only produce a candidate; an incorrect candidate makes the circuit unsatisfiable.
func fp4InvHint(nativeMod *big.Int, nativeInputs, nativeOutputs []*big.Int) error {
	return emulated.UnwrapHint(nativeInputs, nativeOutputs,
		func(p *big.Int, in []*big.Int, out []*big.Int) error {
			beta := big.NewInt(Beta)
			a0, a1, a2, a3 := in[0], in[1], in[2], in[3]
			mul := func(x, y *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Mul(x, y), p) }
			add := func(x, y *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Add(x, y), p) }
			sub := func(x, y *big.Int) *big.Int { return new(big.Int).Mod(new(big.Int).Sub(x, y), p) }
			dbl := func(x *big.Int) *big.Int { return add(x, x) }

			// b0 = a0^2 + BETA*(a1*(a3+a3) - a2^2)
			b0 := add(mul(a0, a0), mul(beta, sub(mul(a1, dbl(a3)), mul(a2, a2))))
			// b2 = a0*(a2+a2) - a1^2 + BETA*a3^2
			b2 := add(sub(mul(a0, dbl(a2)), mul(a1, a1)), mul(beta, mul(a3, a3)))
			// c = b0^2 + BETA*b2^2
			c := add(mul(b0, b0), mul(beta, mul(b2, b2)))
			ic := new(big.Int).ModInverse(c, p)
			if ic == nil {
				// c == 0 only if a == 0; produce 0 (circuit's a*inv==1 will then reject).
				ic = big.NewInt(0)
			}
			b0 = mul(b0, ic)
			b2 = mul(b2, ic)
			// out = a' * b' * inv(c), with NBETA = -BETA mod p.
			out[0].Set(add(mul(a0, b0), mul(beta, mul(a2, b2))))
			out[1].Set(add(mul(sub(big.NewInt(0), a1), b0), mul(sub(p, beta), mul(a3, b2))))
			out[2].Set(add(mul(sub(big.NewInt(0), a0), b2), mul(a2, b0)))
			out[3].Set(sub(mul(a1, b2), mul(a3, b0)))
			return nil
		})
}

func init() { solver.RegisterHint(fp4InvHint) }

// E4Inv returns a^{-1} in Fp4, computed by hint and enforced by a*inv == 1. Requires a != 0
// (a == 0 yields an unsatisfiable constraint). Matches risc0 ExtElem::inv on nonzero inputs.
func (e *Field) E4Inv(a E4) E4 {
	outs, err := e.f.NewHint(fp4InvHint, 4, a.C[0], a.C[1], a.C[2], a.C[3])
	if err != nil {
		panic(err)
	}
	inv := E4{C: [4]*Elem{outs[0], outs[1], outs[2], outs[3]}}
	e.E4AssertEq(e.E4Mul(a, inv), e.E4One())
	return inv
}

// canonicalTopBits / canonicalLowBits describe p - 1 = 15·2^27 (bits 27..30 set, bits 0..26 clear).
// They are DERIVED from the gnark BabyBear modulus at init (and the init panics if p - 1 does not
// have this shape), not written from memory; the canonicality argument below depends on it.
const (
	canonicalLowBits = 27 // p - 1 has its low 27 bits clear
	canonicalTopBits = 4  // ... and bits 27..30 set
)

func init() {
	pm1 := new(big.Int).Sub(modulus(), big.NewInt(1))
	want := new(big.Int).Lsh(big.NewInt(1<<canonicalTopBits-1), canonicalLowBits)
	if pm1.Cmp(want) != 0 {
		panic("babybear: p - 1 is not 15·2^27; the canonicality check in canonicalBits is invalid")
	}
}

// canonicalBits decomposes v into 31 Boolean bits and constrains v to be a canonical BabyBear
// element, 0 <= v < p. It is the single implementation of the F1 canonicality check (used by
// IngestElem and AssertCanonical).
//
// HAND-ROLLED: transcribed from RISC0's own fix for the BIT_AND_ELEM canonicality bug.
//
// Why it is reasonable: risc0 v3.1.0 (GHSA-g6qg-9j8p-7j87 part (b), zirgen commit 32ea52e
// "Require canonical bit decompositions in BIT_AND_ELEM") fixed the SAME problem this function
// solves - a 31-bit decomposition of a BabyBear value is unique only if the 31-bit integer is < p -
// with exactly this argument (zirgen/circuit/recursion/bits.cpp, BitAndElemImpl::verifyCanonical):
// "A 31-bit integer is >= P exactly when bits 27-30 are all set and at least one of bits 0-26 is
// set." RISC0's recursion circuit enforces it as eqz((top4 - top)·low27) with a twit `top`; over
// R1CS the same predicate is (b27·b28·b29·b30)·low27 == 0. It is the canonicality rule RISC0's own
// verifier circuit relies on for its claim digests, reused here for the seal-element boundary.
//
// Soundness (complete argument):
//   - ToBinary(v, 31) forces v = Σ_{i<31} b_i·2^i with every b_i ∈ {0,1} (gnark std/math/bits:
//     AssertIsBoolean per bit + Σ == v), so 0 <= v < 2^31. Write v = h·2^27 + low27 with
//     h = Σ_{i=27..30} b_i·2^(i-27) ∈ [0,16) and low27 = Σ_{i<27} b_i·2^i ∈ [0, 2^27).
//   - p - 1 = 15·2^27 (checked at init), so v <= p - 1  <=>  h < 15  OR  (h = 15 AND low27 = 0).
//     Hence v >= p  <=>  h = 15 AND low27 != 0.
//   - h = 15  <=>  b27 = b28 = b29 = b30 = 1  <=>  t := b27·b28·b29·b30 = 1 (product of Booleans).
//   - The constraint t·low27 = 0 holds in Fr iff it holds over the integers, because t ∈ {0,1} and
//     low27 < 2^27 < r, so 0 <= t·low27 < r. It is violated exactly when t = 1 and low27 != 0,
//     i.e. exactly when v >= p. Completeness: every canonical v satisfies it.
//
// Checked exhaustively over all 2^31 inputs by TestCanonicalPredicateExhaustive, and on the real
// R1CS at the boundaries by TestCanonicalBoundaries. Cost: 31 bits + 4 constraints (the previous
// second 31-bit decomposition of p-1-v cost 32).
func (e *Field) canonicalBits(v frontend.Variable) []frontend.Variable {
	bits := e.api.ToBinary(v, canonicalLowBits+canonicalTopBits) // 0 <= v < 2^31, each bit Boolean
	top := bits[canonicalLowBits:]                                // b27..b30
	t := e.api.Mul(top[0], top[1], top[2:]...)                    // 1 iff all four are set
	low27 := e.api.FromBinary(bits[:canonicalLowBits]...)
	e.api.AssertIsEqual(e.api.Mul(t, low27), 0) // excludes exactly v >= p
	return bits
}

// AssertCanonical enforces that a native Variable holds a canonical BabyBear element in
// [0, p), matching the validity check the RISC0 verifier applies to every field element it
// reads from the seal (read_field_elem_slice). Rejects the gap region [p, 2^31) and everything
// >= 2^31. See canonicalBits for the argument.
func (e *Field) AssertCanonical(v frontend.Variable) {
	e.canonicalBits(v)
}

// IngestElem brings an off-circuit-parsed seal field element into the circuit as a TRUSTED
// canonical BabyBear value available in BOTH representations from a single source wire. `v` is the
// native BLS-Fr variable the seal parser produced (used by poseidon/Merkle/transcript). IngestElem:
//
//   - range-checks v in [0, p) — the canonicality the RISC0 verifier applies to every element it
//     reads (read_field_elem_slice); this is the F1 obligation, and
//   - derives the emulated Element from the SAME 31-bit decomposition of v, so the emulated value
//     (used by Fp4/FRI/DEEP) and the native v provably encode the identical integer — the F2
//     native↔emulated binding, enforced structurally (there is no second witness that could
//     diverge), not by a separate equality assertion.
//
// It returns the unchanged native v and the bound emulated element. The driver calls this once per
// seal field element and feeds v to the native side and the element to the emulated side.
func (e *Field) IngestElem(v frontend.Variable) (frontend.Variable, *Elem) {
	bits := e.canonicalBits(v)      // 0 <= v < p (canonical, F1) - see canonicalBits
	return v, e.f.FromBits(bits...) // emulated value == v, from the same wire (F2)
}

// AssertElemEq asserts two emulated BabyBear elements are equal (thin wrapper used by ingest tests
// and the driver to bind a derived element to an expected value).
func (e *Field) AssertElemEq(a, b *Elem) { e.f.AssertIsEqual(a, b) }

// FromCanonicalNative converts a native value that is ALREADY proven canonical (`v < p`) into the
// emulated representation, via a single 31-bit decomposition (the F2 native↔emulated binding) and
// WITHOUT re-checking canonicality. Use this only for values whose `v < p` is already constrained
// elsewhere — e.g. sponge `RandomElem` outputs, which the divmod binding pins to `r ≤ p-1`. For
// untrusted seal-read elements use IngestElem (which also performs the F1 canonicality check).
//
// Precondition: v < p is constrained by the caller. The 31-bit decomposition bounds v by 2^31, not by p;
// for p ≤ v < 2^31 the emulated element would equal v - p while the native wire holds v, and the
// native and emulated paths would see different values.
func (e *Field) FromCanonicalNative(v frontend.Variable) *Elem {
	return e.f.FromBits(e.api.ToBinary(v, 31)...)
}
