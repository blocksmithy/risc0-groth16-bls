package babybear

import (
	"fmt"
	"math/big"
	"math/bits"
	"reflect"
)

// Reuse of modular reductions.
//
// gnark's emulated field is lazy: a product or sum is kept as an unreduced integer together with a
// bound on its size ("overflow", the number of bits above the 31 of the modulus). An operation whose
// result could exceed the limit first reduces an operand, which costs one hint pair (q, r) with a
// range check of both. gnark (std/math/emulated/field_ops.go, reduceAndOp, v0.16.5) reduces a LOCAL
// copy and drops it afterwards. In E4Mul every coordinate takes part in four products, so an oversized
// coordinate was reduced up to four times.
//
// The functions below call gnark's own Reduce, remember the result per element, and use it from then
// on. They also add long sums with gnark's Sum, whose bound grows with log2(n) instead of by one bit
// per term.
//
// Soundness. Every value still comes from gnark's public operations (Reduce, Mul, Add, Sub, MulConst,
// Sum). Reduce(x) ≡ x (mod p), enforced by gnark, so replacing x by Reduce(x) in an expression over
// F_p does not change its value mod p. What changes is only WHICH representative is used and how
// often a reduction is emitted. The bound read here decides when to reduce; a wrong decision could
// not make gnark accept a false product, because gnark tracks the bound itself and sizes each
// quotient range check from it. Sum is the one operation that does not check the limit, so sum()
// establishes it before the call.

// maxOverflow is the largest overflow a result may have before an operand is reduced. gnark's own limit
// is 96 (maxLazyOverflow). A lower value reduces earlier with shorter quotients. The choice affects the
// size of the circuit only: on the full verifier 92 is the smallest of 14 values from 60 to 96, for R1CS
// and for PLONK alike.
const maxOverflow = 92

// productHeadroom is the most that E4Mul adds on top of a single product, in bits. For c0: the sum of
// three products (+2), the multiplication by -11 (+2 for the negation, +4 for the constant) and the sum
// of two terms (+2). c1 also needs 10, c2 needs 9 and c3 needs 3.
const productHeadroom = 10

var overflowField = func() int {
	f, ok := reflect.TypeOf(Elem{}).FieldByName("overflow")
	if !ok || f.Type.Kind() != reflect.Uint || len(f.Index) != 1 {
		panic("babybear: gnark's emulated.Element has no field `overflow uint`; check reduce.go against this gnark version")
	}
	return f.Index[0]
}()

// overflow reads gnark's own bound for x (an unexported field), so there is no second bookkeeping that
// could drift from gnark's.
func overflow(x *Elem) uint { return uint(reflect.ValueOf(x).Elem().Field(overflowField).Uint()) }

// current returns the reduced form of x if x was reduced before, else x.
func (e *Field) current(x *Elem) *Elem {
	if r, ok := e.reduced[x]; ok {
		return r
	}
	return x
}

// reduce returns Reduce(x), emitting the reduction at most once per element.
func (e *Field) reduce(x *Elem) *Elem {
	if r, ok := e.reduced[x]; ok {
		return r
	}
	r := e.f.Reduce(x)
	e.reduced[x] = r
	e.reduced[r] = r // a reduced element is never reduced again
	return r
}

// fit reduces the larger operand, then the other one, until the result bound is within the limit.
func (e *Field) fit(x, y *Elem, bound func(ox, oy uint) uint) (*Elem, *Elem) {
	x, y = e.current(x), e.current(y)
	for i := 0; bound(overflow(x), overflow(y)) > maxOverflow; i++ {
		if i == 2 {
			panic(fmt.Sprintf("babybear: overflow %d and %d after reducing both operands", overflow(x), overflow(y)))
		}
		if overflow(x) >= overflow(y) {
			x = e.reduce(x)
		} else {
			y = e.reduce(y)
		}
	}
	return x, y
}

// fitOne is fit for an operation with one variable operand.
func (e *Field) fitOne(x *Elem, growth uint) *Elem {
	x = e.current(x)
	if overflow(x)+growth > maxOverflow {
		x = e.reduce(x)
	}
	if overflow(x)+growth > maxOverflow {
		panic(fmt.Sprintf("babybear: overflow %d + %d exceeds the limit after a reduction", overflow(x), growth))
	}
	return x
}

// mul returns x·y with at least `headroom` bits left below the limit.
func (e *Field) mul(x, y *Elem, headroom uint) *Elem {
	x, y = e.fit(x, y, func(ox, oy uint) uint { return 32 + ox + oy + headroom }) // gnark mulResultOverflow
	return e.f.Mul(x, y)
}

func (e *Field) add(x, y *Elem) *Elem {
	x, y = e.fit(x, y, func(ox, oy uint) uint { return max(ox, oy) + 1 }) // gnark addPreCond
	return e.f.Add(x, y)
}

func (e *Field) sub(x, y *Elem) *Elem {
	x, y = e.fit(x, y, func(ox, oy uint) uint { return max(ox, oy+1) + 1 }) // gnark subPreCond
	return e.f.Sub(x, y)
}

// mulConst returns c·x. A negative c is a negation (+2 bits) and a multiplication by |c|.
func (e *Field) mulConst(x *Elem, c *big.Int) *Elem {
	return e.f.MulConst(e.fitOne(x, uint(c.BitLen())+2), c)
}

// sum returns the sum of xs. gnark's Sum does not check the limit, so it is established here.
func (e *Field) sum(xs ...*Elem) *Elem {
	if len(xs) == 1 {
		return xs[0]
	}
	growth := uint(bits.Len(uint(len(xs)))) // gnark Sum: addOverflow
	ys := make([]*Elem, len(xs))
	for i, x := range xs {
		ys[i] = e.fitOne(x, growth)
	}
	return e.f.Sum(ys...)
}

// E4Sum returns the sum of xs (zero for none).
func (e *Field) E4Sum(xs ...E4) E4 {
	if len(xs) == 0 {
		return e.E4Zero()
	}
	var out E4
	for i := range out.C {
		col := make([]*Elem, len(xs))
		for j := range xs {
			col[j] = xs[j].C[i]
		}
		out.C[i] = e.sum(col...)
	}
	return out
}
