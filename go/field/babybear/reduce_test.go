package babybear

import (
	"fmt"
	"math/big"
	"math/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/test"
)

// A random program over Fp4: a pool of inputs and a list of operations, each appending its result to the
// pool. Operands are drawn from the whole pool, so old results are reused and bounds pile up.
const (
	progInputs = 6
	progSteps  = 120
	opKinds    = 6
)

type progOp struct {
	kind, a, b int
	c          *big.Int
	many       []int
}

func randomProgram(rng *rand.Rand) []progOp {
	ops := make([]progOp, progSteps)
	for i := range ops {
		n := progInputs + i
		o := progOp{kind: rng.Intn(opKinds), a: rng.Intn(n), b: rng.Intn(n), c: big.NewInt(rng.Int63n(modulus().Int64()))}
		if rng.Intn(2) == 0 {
			o.a = n - 1 // build long chains
		}
		for j := 0; j < 1+rng.Intn(40); j++ {
			o.many = append(o.many, rng.Intn(n))
		}
		ops[i] = o
	}
	return ops
}

// evalProgram is the same program over plain integers mod p: schoolbook product, then X^4 = -11.
func evalProgram(in [progInputs][4]int64, ops []progOp) [][4]*big.Int {
	p := modulus()
	var pool [][4]*big.Int
	for _, v := range in {
		var e [4]*big.Int
		for i := range e {
			e[i] = big.NewInt(v[i])
		}
		pool = append(pool, e)
	}
	zip := func(a, b [4]*big.Int, f func(x, y *big.Int) *big.Int) (r [4]*big.Int) {
		for i := range r {
			r[i] = f(a[i], b[i])
			r[i].Mod(r[i], p)
		}
		return
	}
	add := func(x, y *big.Int) *big.Int { return new(big.Int).Add(x, y) }
	for _, o := range ops {
		a, b := pool[o.a], pool[o.b]
		var r [4]*big.Int
		switch o.kind {
		case 0:
			var prod [8]*big.Int
			for i := range prod {
				prod[i] = new(big.Int)
			}
			for i := range a {
				for j := range b {
					prod[i+j].Add(prod[i+j], new(big.Int).Mul(a[i], b[j]))
				}
			}
			for i := range r {
				r[i] = new(big.Int).Sub(prod[i], new(big.Int).Mul(big.NewInt(11), prod[i+4]))
				r[i].Mod(r[i], p)
			}
		case 1:
			r = zip(a, b, add)
		case 2:
			r = zip(a, b, func(x, y *big.Int) *big.Int { return new(big.Int).Sub(x, y) })
		case 3:
			r = zip(a, a, func(x, _ *big.Int) *big.Int { return new(big.Int).Mul(x, o.c) })
		case 4:
			r = zip(a, a, func(x, _ *big.Int) *big.Int { return new(big.Int).Mul(x, b[0]) })
		case 5:
			r = pool[o.many[0]]
			for _, j := range o.many[1:] {
				r = zip(r, pool[j], add)
			}
		}
		pool = append(pool, r)
	}
	return pool
}

type progCircuit struct {
	In  [progInputs][4]frontend.Variable
	Out [progSteps][4]frontend.Variable
	ops []progOp
}

func (c *progCircuit) Define(api frontend.API) error {
	f, err := NewField(api)
	if err != nil {
		return err
	}
	var pool []E4
	ingest := func(v [4]frontend.Variable) (e E4) {
		for i := range v {
			_, e.C[i] = f.IngestElem(v[i])
		}
		return
	}
	for _, v := range c.In {
		pool = append(pool, ingest(v))
	}
	for i, o := range c.ops {
		a, b := pool[o.a], pool[o.b]
		var r E4
		switch o.kind {
		case 0:
			r = f.E4Mul(a, b)
		case 1:
			r = f.E4Add(a, b)
		case 2:
			r = f.E4Sub(a, b)
		case 3:
			r = f.E4ScalarMulConst(a, o.c)
		case 4:
			r = f.E4ScalarMul(a, b.C[0])
		case 5:
			var xs []E4
			for _, j := range o.many {
				xs = append(xs, pool[j])
			}
			r = f.E4Sum(xs...)
		}
		for j, x := range r.C {
			if overflow(x) > maxOverflow {
				return fmt.Errorf("step %d (kind %d) coordinate %d: overflow %d above the limit", i, o.kind, j, overflow(x))
			}
			// Under the test engine a limb is the actual integer: the bound must hold for it.
			if len(x.Limbs) == 0 {
				continue // a compile-time zero has no limbs
			}
			if v, ok := x.Limbs[0].(*big.Int); ok && v.BitLen() > 31+int(overflow(x)) {
				return fmt.Errorf("step %d (kind %d) coordinate %d: %d bits, bound says %d", i, o.kind, j, v.BitLen(), 31+overflow(x))
			}
		}
		f.E4AssertEq(r, ingest(c.Out[i]))
		pool = append(pool, r)
	}
	return nil
}

func TestReusedReductionsRandomPrograms(t *testing.T) {
	field := ecc.BLS12_381.ScalarField()
	rng := rand.New(rand.NewSource(20261217))
	p := modulus().Int64()
	for trial := 0; trial < 24; trial++ {
		ops := randomProgram(rng)
		var in [progInputs][4]int64
		for i := range in {
			for j := range in[i] {
				switch rng.Intn(4) {
				case 0:
					in[i][j] = p - 1
				case 1:
					in[i][j] = rng.Int63n(2)
				default:
					in[i][j] = rng.Int63n(p)
				}
				if trial < 4 {
					in[i][j] = p - 1 // largest inputs: the bounds are tightest here
				}
			}
		}
		pool := evalProgram(in, ops)
		w := &progCircuit{ops: ops}
		for i := range in {
			for j := range in[i] {
				w.In[i][j] = in[i][j]
			}
		}
		for i := range w.Out {
			for j := range w.Out[i] {
				w.Out[i][j] = pool[progInputs+i][j]
			}
		}
		if err := test.IsSolved(&progCircuit{ops: ops}, w, field); err != nil {
			t.Fatalf("trial %d: %v", trial, err)
		}
		// Negative control: one wrong coordinate of one result.
		i, j := rng.Intn(progSteps), rng.Intn(4)
		v := new(big.Int).Add(pool[progInputs+i][j], big.NewInt(1))
		w.Out[i][j] = v.Mod(v, modulus())
		if test.IsSolved(&progCircuit{ops: ops}, w, field) == nil {
			t.Fatalf("trial %d: wrong result of step %d accepted", trial, i)
		}
		if trial > 1 {
			continue
		}
		// The same program as a compiled constraint system, in both arithmetizations.
		for name, b := range map[string]frontend.NewBuilder{"r1cs": r1cs.NewBuilder[constraint.U64], "scs": scs.NewBuilder[constraint.U64]} {
			ccs, err := frontend.Compile(field, b, &progCircuit{ops: ops})
			if err != nil {
				t.Fatalf("trial %d %s: %v", trial, name, err)
			}
			solve := func() error {
				wit, err := frontend.NewWitness(w, field)
				if err != nil {
					t.Fatal(err)
				}
				return ccs.IsSolved(wit, commitmentStandIn())
			}
			if solve() == nil {
				t.Fatalf("trial %d %s: wrong result accepted", trial, name)
			}
			good := w.Out[i][j]
			w.Out[i][j] = pool[progInputs+i][j]
			if err := solve(); err != nil {
				t.Fatalf("trial %d %s: %v", trial, name, err)
			}
			w.Out[i][j] = good
		}
	}
}

// reuseCircuit multiplies two oversized elements twice and records how many reductions were emitted.
type reuseCircuit struct {
	A, B       [4]frontend.Variable
	reductions *int
}

func (c *reuseCircuit) Define(api frontend.API) error {
	f, err := NewField(api)
	if err != nil {
		return err
	}
	var a, b E4
	for i := range c.A {
		_, a.C[i] = f.IngestElem(c.A[i])
		_, b.C[i] = f.IngestElem(c.B[i])
	}
	a, b = f.E4Mul(a, a), f.E4Mul(b, b) // about 42 bits of overflow each
	f.E4Mul(a, b)
	f.E4Mul(a, b)
	n := 0
	for x, r := range f.reduced {
		if x != r {
			n++
		}
	}
	*c.reductions = n
	return nil
}

func TestEachElementIsReducedOnce(t *testing.T) {
	n := 0
	if _, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &reuseCircuit{reductions: &n}); err != nil {
		t.Fatal(err)
	}
	if n == 0 || n > 8 {
		t.Fatalf("%d reductions for two oversized Fp4 operands used in two products, want 1 to 8 (one per coordinate)", n)
	}
}
