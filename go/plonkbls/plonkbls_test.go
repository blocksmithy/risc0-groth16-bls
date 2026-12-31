package plonkbls

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	plonkbls "github.com/consensys/gnark/backend/plonk/bls12-381"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"

	"github.com/blocksmithy/risc0-groth16-bls/go/field/babybear"
	"github.com/blocksmithy/risc0-groth16-bls/go/serialize"
)

// smallCircuit has the shape of the receipt circuit in small: native public inputs, emulated BabyBear
// arithmetic, and through its range checks exactly one commitment.
type smallCircuit struct {
	A, B frontend.Variable `gnark:",public"`
	X    frontend.Variable
}

func (c *smallCircuit) Define(api frontend.API) error {
	f, err := babybear.NewField(api)
	if err != nil {
		return err
	}
	native, emu := f.IngestElem(c.A)
	f.AssertElemEq(emu, f.FromCanonicalNative(native))
	api.AssertIsEqual(api.Mul(c.X, c.X), c.B)
	return nil
}

type fixture struct {
	ccs                constraint.ConstraintSystem
	domain             uint64
	commons            []byte // a phase-1 file as our ceremony tools write it
	tauG2              string
	pk                 *plonkbls.ProvingKey
	vk, proof, public  []byte
	publicOfOtherClaim []byte
}

var small = sync.OnceValues(func() (*fixture, error) {
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), scs.NewBuilder, &smallCircuit{})
	if err != nil {
		return nil, err
	}
	x := &fixture{ccs: ccs, domain: DomainSize(ccs)}

	// Phase 1 of the same size as the domain: it has 2N-1 powers, enough for N+3.
	p1 := mpcsetup.NewPhase1(x.domain)
	p1.Contribute()
	commons := p1.Seal([]byte("test beacon"))
	var buf bytes.Buffer
	if _, err := commons.WriteTo(&buf); err != nil {
		return nil, err
	}
	x.commons = buf.Bytes()
	tau2 := commons.G2.Tau[1].Bytes()
	x.tauG2 = hex.EncodeToString(tau2[:])

	srs, err := readCommons(bytes.NewReader(x.commons), x.domain, x.tauG2)
	if err != nil {
		return nil, err
	}
	if x.pk, err = Setup(ccs, srs); err != nil {
		return nil, err
	}
	w, err := frontend.NewWitness(&smallCircuit{A: 12345, B: 49, X: 7}, ecc.BLS12_381.ScalarField())
	if err != nil {
		return nil, err
	}
	if x.vk, x.proof, x.public, err = Prove(ccs, x.pk, w); err != nil {
		return nil, err
	}
	x.publicOfOtherClaim = bytes.Clone(x.public)
	x.publicOfOtherClaim[len(x.public)-1]++ // B = 50
	return x, nil
})

func smallFixture(t *testing.T) *fixture {
	t.Helper()
	x, err := small()
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestProveVerify(t *testing.T) {
	x := smallFixture(t)
	if err := Verify(x.vk, x.proof, x.public); err != nil {
		t.Fatal(err)
	}
	if len(x.proof) != 740 {
		t.Errorf("proof has %d bytes; the format says 740 for one commitment", len(x.proof))
	}
	if err := Verify(x.vk, x.proof, x.publicOfOtherClaim); err == nil {
		t.Error("the proof verifies for another public input")
	}
}

func TestProveRefusesFalseStatement(t *testing.T) {
	x := smallFixture(t)
	w, err := frontend.NewWitness(&smallCircuit{A: 12345, B: 50, X: 7}, ecc.BLS12_381.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := Prove(x.ccs, x.pk, w); err == nil {
		t.Error("proved 7*7 = 50")
	}
}

// Every byte of proof, public inputs and key has to matter.
func TestEveryByteCounts(t *testing.T) {
	x := smallFixture(t)
	files := [3][]byte{x.vk, x.proof, x.public}
	for k, name := range []string{"vk", "proof", "public"} {
		for i := range files[k] {
			in := files
			in[k] = bytes.Clone(files[k])
			in[k][i] ^= 1
			if Verify(in[0], in[1], in[2]) == nil {
				t.Errorf("%s: verifies with byte %d changed", name, i)
			}
		}
		for _, change := range []func([]byte) []byte{
			func(b []byte) []byte { return append(bytes.Clone(b), 0) },
			func(b []byte) []byte { return b[:len(b)-1] },
			func([]byte) []byte { return nil },
		} {
			in := files
			in[k] = change(files[k])
			if Verify(in[0], in[1], in[2]) == nil {
				t.Errorf("%s: verifies with %d instead of %d bytes", name, len(in[k]), len(files[k]))
			}
		}
	}
}

func TestDecodersAreExactInverses(t *testing.T) {
	x := smallFixture(t)
	vk, err := serialize.DecodePlonkVK(x.vk)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := PortableVK(vk); err != nil || !bytes.Equal(b, x.vk) {
		t.Errorf("vk does not round-trip: %v", err)
	}
	proof, err := serialize.DecodePlonkProof(x.proof)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := serialize.EncodePlonkProof(&b, proof); err != nil || !bytes.Equal(b.Bytes(), x.proof) {
		t.Errorf("proof does not round-trip: %v", err)
	}
}

// A count field must not make the decoder reserve memory for entries that are not there.
func TestHostileCounts(t *testing.T) {
	x := smallFixture(t)
	proof := bytes.Clone(x.proof)
	binary.BigEndian.PutUint32(proof[7*48:], 1<<32-1)
	if _, err := serialize.DecodePlonkProof(proof); err == nil {
		t.Error("proof with 2^32-1 commitments accepted")
	}
	vk := bytes.Clone(x.vk)
	binary.BigEndian.PutUint32(vk[8+8+4+32+32+8*48:], 1<<32-1)
	if _, err := serialize.DecodePlonkVK(vk); err == nil {
		t.Error("vk with 2^32-1 commitments accepted")
	}
}

// The key depends on nothing but circuit and parameters, whatever file the parameters come from.
func TestSetupIsDeterministic(t *testing.T) {
	x := smallFixture(t)
	srs, err := readCommons(bytes.NewReader(x.commons), x.domain, x.tauG2)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := Setup(x.ccs, srs)
	if err != nil {
		t.Fatal(err)
	}
	if vk, err := PortableVK(pk.Vk); err != nil || !bytes.Equal(vk, x.vk) {
		t.Errorf("a second setup gives another key: %v", err)
	}

	dev, err := InsecureDevSRS(x.domain)
	if err != nil {
		t.Fatal(err)
	}
	if pk, err = Setup(x.ccs, dev); err != nil {
		t.Fatal(err)
	}
	vk, err := PortableVK(pk.Vk)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(vk, x.vk) {
		t.Error("other parameters give the same key")
	}
	if Verify(vk, x.proof, x.public) == nil {
		t.Error("a proof verifies under the key of other parameters")
	}
}

func TestReadCommonsRefusesWrongFiles(t *testing.T) {
	x := smallFixture(t)
	const g1 = 8 + 96
	point := func(b []byte, i int) []byte { return b[g1+48*i : g1+48*(i+1)] }
	for _, c := range []struct {
		name, want string
		change     func(b []byte) []byte
	}{
		{"unchanged", "", func(b []byte) []byte { return b }},
		{"another [τ]₂", "[τ]₂ is not the expected one", func(b []byte) []byte {
			copy(b[g1+48*(2*x.domain-2):], b[8:g1]) // [β]₂
			return b
		}},
		{"one power replaced by a valid point", "not the powers of τ", func(b []byte) []byte {
			copy(point(b, 5), point(b, 6))
			return b
		}},
		{"the last power that is read", "not the powers of τ", func(b []byte) []byte {
			copy(point(b, int(x.domain)+1), point(b, 0))
			return b
		}},
		{"a damaged point", "[τ^4]₁", func(b []byte) []byte {
			copy(point(b, 3), bytes.Repeat([]byte{0xff}, 48))
			return b
		}},
		{"too short", "EOF", func(b []byte) []byte { return b[:g1+48*x.domain] }},
		{"empty", "read header", func([]byte) []byte { return nil }},
	} {
		_, err := readCommons(bytes.NewReader(c.change(bytes.Clone(x.commons))), x.domain, x.tauG2)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: got %v, want an error with %q", c.name, err, c.want)
		}
	}
	if _, err := readCommons(bytes.NewReader(x.commons), 2*x.domain, x.tauG2); err == nil {
		t.Error("a file that is too small for the domain is accepted")
	}
}

func TestPinnedKey(t *testing.T) {
	id, vk, err := Pinned()
	if err != nil {
		t.Fatal(err)
	}
	if vk.Size != id.Circuit.DomainSize || int(vk.NbPublicVariables) != id.Circuit.NbPublic || id.Circuit.NbPublic != 5 {
		t.Errorf("%s and %s disagree: %+v", KeyFile, VKFile, id)
	}
	if err := CheckPinned(vk); err != nil {
		t.Errorf("the pinned key is refused: %v", err)
	}
	x := smallFixture(t)
	if CheckPinned(x.pk.Vk) == nil {
		t.Error("another key passes as the pinned one")
	}

	// The two files are only accepted together, and only on the Filecoin parameters.
	if _, _, err := parsePin(pinnedKeyJSON, x.vk); err == nil {
		t.Error("a key that does not match key.json is accepted")
	}
	foreign, err := json.Marshal(KeyID{Circuit: id.Circuit, TauG2: x.tauG2, VKSHA256: SHA256Hex(x.vk)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := parsePin(foreign, x.vk); err == nil || !strings.Contains(err.Error(), "Filecoin") {
		t.Errorf("a pin on other parameters: %v", err)
	}
}
