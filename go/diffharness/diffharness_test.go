package diffharness

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blocksmithy/risc0-groth16-bls/go/stark"
)

func baseSeal(t *testing.T) []uint32 {
	t.Helper()
	s, _, err := ReadSealFile(filepath.Join("..", "..", "testdata", "identity_bls", "seal.bin"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func parseSeal(s []uint32) error {
	if _, err := stark.ParsePrefix(s); err != nil {
		return err
	}
	_, err := stark.ParseQueries(s)
	return err
}

// TestLayoutMatchesParser cross-checks the layout derived here with go/stark's parser: giving the
// first element of a region a non-canonical encoding must make the parser fail on exactly that word
// (field) or digest (8 words), which pins both the offset and the word kind of every region.
func TestLayoutMatchesParser(t *testing.T) {
	if QueryStart() != 4717 || QueryWords() != 1019 || QueryStart()+nQueries*QueryWords() != SealWords {
		t.Fatalf("layout sizes: query start %d, query words %d", QueryStart(), QueryWords())
	}
	base := baseSeal(t)
	regions := append(PrefixRegions(), QueryRegions(0)...)
	regions = append(regions, QueryRegions(nQueries-1)...)
	for _, r := range regions {
		s, err := encodingTwin(base, r.Off)
		if err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
		err = parseSeal(s)
		want := fmt.Sprintf("word %d: non-canonical field element", r.Off)
		if r.Kind == DigestWords {
			want = fmt.Sprintf("words %d..%d: non-canonical digest", r.Off, r.Off+7)
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s (offset %d): parser error %v, want %q", r.Name, r.Off, err, want)
		}
	}
}

// TestStatement checks that the default statement is the base seal's: its public inputs equal the
// ones the prover assigns (claim digest from the seal's globals, control root and control id from
// go/stark's constants).
func TestStatement(t *testing.T) {
	c, err := stark.AssignReceipt(baseSeal(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	p, err := StatementPublics(DefaultStatement)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name      string
		got, want any
	}{
		{"control root low", p.ControlRootLow, c.ControlRootLow},
		{"control root high", p.ControlRootHigh, c.ControlRootHigh},
		{"claim digest low", p.ClaimDigestLow, c.ClaimDigestLow},
		{"claim digest high", p.ClaimDigestHigh, c.ClaimDigestHigh},
		{"control id", p.ControlID, c.ControlID},
	} {
		if x.got.(*big.Int).Cmp(x.want.(*big.Int)) != 0 {
			t.Errorf("%s: statement %v, assigned %v", x.name, x.got, x.want)
		}
	}
}

// TestStatementControlIDPlusR checks the aliasing case: BLS_IDENTITY_CONTROL_ID + r is a different
// 32-byte digest with the same value mod r, and must not become a public input.
func TestStatementControlIDPlusR(t *testing.T) {
	h, err := controlIDPlusR(ControlID)
	if err != nil {
		t.Fatal(err)
	}
	if h == ControlID {
		t.Fatal("plus-r digest equals the control id")
	}
	if _, err := StatementPublics(withControlID(h)); err == nil {
		t.Fatal("control id + r accepted as a public input")
	}
}

func TestGenerateIsDeterministic(t *testing.T) {
	base := baseSeal(t)
	a, err := Generate(base)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(b) {
		t.Fatalf("%d vs %d cases", len(a), len(b))
	}
	for i := range a {
		if a[i].ID != b[i].ID || sha256.Sum256(sealBytes(a[i].Seal)) != sha256.Sum256(sealBytes(b[i].Seal)) {
			t.Fatalf("case %d differs between runs (%s / %s)", i, a[i].ID, b[i].ID)
		}
	}
	if a[0].ID != "positive/base" || !a[0].Expect.Accept {
		t.Fatal("the first case must be the unchanged base seal, expected to accept")
	}
	t.Logf("%d cases", len(a))
}

// TestAssignStagePredictions checks the cheap half of every prediction without solving: cases
// predicted to be rejected at assign must fail stark.AssignReceipt, all others must pass it, and
// every mutated seal must actually differ from the base.
func TestAssignStagePredictions(t *testing.T) {
	base := baseSeal(t)
	cases, err := Generate(base)
	if err != nil {
		t.Fatal(err)
	}
	baseSum := sha256.Sum256(sealBytes(base))
	for _, c := range cases {
		_, err := stark.AssignReceipt(c.Seal, nQueries)
		if (err != nil) != (c.Expect.Stage == StageAssign) {
			t.Errorf("%s: AssignReceipt error %v, predicted stage %q", c.ID, err, c.Expect.Stage)
		}
		if c.ID != "positive/base" && c.Statement == nil && sha256.Sum256(sealBytes(c.Seal)) == baseSum {
			t.Errorf("%s: seal identical to the base and no statement change", c.ID)
		}
	}
}

// TestExtraSeals checks the committed extra valid seals (Phase 3), if any: each loads with its
// recorded SHA-256, is canonically encoded, its claim digest is the one in its own globals, and its
// cases pass the assign-stage predictions.
func TestExtraSeals(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "identity_bls", "extra", "extra.json")
	if _, err := os.Stat(path); err != nil {
		t.Skip("no extra seals committed")
	}
	extras, err := LoadExtras(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range extras {
		c, err := stark.AssignReceipt(x.Seal, 1)
		if err != nil {
			t.Fatalf("%s: %v", x.Tag, err)
		}
		p, err := StatementPublics(withClaim(x.ClaimDigest))
		if err != nil {
			t.Fatal(err)
		}
		if c.ClaimDigestLow.(*big.Int).Cmp(p.ClaimDigestLow) != 0 || c.ClaimDigestHigh.(*big.Int).Cmp(p.ClaimDigestHigh) != 0 {
			t.Errorf("%s: claim digest %s is not the one in its globals", x.Tag, x.ClaimDigest)
		}
		cases, err := GenerateExtra(x.Tag, x.Seed, x.Seal, x.ClaimDigest)
		if err != nil {
			t.Fatal(err)
		}
		for _, cs := range cases {
			if _, err := stark.AssignReceipt(cs.Seal, nQueries); (err != nil) != (cs.Expect.Stage == StageAssign) {
				t.Errorf("%s: AssignReceipt error %v, predicted stage %q", cs.ID, err, cs.Expect.Stage)
			}
		}
	}
	t.Logf("%d extra seals", len(extras))
}

// TestMutantsApply checks that every mutant's snippet still occurs exactly once in the source, so a
// code change cannot silently turn a mutant into a no-op.
func TestMutantsApply(t *testing.T) {
	seen := map[string]bool{}
	for _, m := range Mutants {
		if seen[m.Name] {
			t.Errorf("duplicate mutant %s", m.Name)
		}
		seen[m.Name] = true
		b, err := os.ReadFile(filepath.Join("..", m.File))
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(b), m.Old); n != 1 {
			t.Errorf("%s: snippet occurs %d times in %s", m.Name, n, m.File)
		}
		if m.Why == "" {
			t.Errorf("%s: no Why", m.Name)
		}
	}
}

func TestDiff(t *testing.T) {
	m := &Manifest{Cases: []ManifestCase{
		{Case: Case{ID: "a", Surface: "s", Expect: acceptBoth}, SHA256: "h1"},
		{Case: Case{ID: "b", Surface: "s", Expect: rejectSolve}, SHA256: "h2"},
	}}
	ok := func() (*VerdictFile, *VerdictFile) {
		c := &VerdictFile{Verdicts: []Verdict{{ID: "a", SHA256: "h1", Accept: true}, {ID: "b", SHA256: "h2", Stage: StageSolve}}}
		r := &VerdictFile{Verdicts: []Verdict{{ID: "a", SHA256: "h1", Accept: true}, {ID: "b", SHA256: "h2", Stage: "verify"}}}
		return c, r
	}
	for _, tc := range []struct {
		name  string
		edit  func(c, r *VerdictFile)
		fails int
	}{
		{"agreement", func(c, r *VerdictFile) {}, 0},
		{"circuit accepts what RISC0 rejects", func(c, r *VerdictFile) { c.Verdicts[1].Accept = true }, 1},
		{"RISC0 accepts what the circuit rejects", func(c, r *VerdictFile) { r.Verdicts[0].Accept = false; c.Verdicts[0].Accept = false }, 1},
		{"different bytes", func(c, r *VerdictFile) { r.Verdicts[1].SHA256 = "x" }, 1},
		{"wrong stage", func(c, r *VerdictFile) { c.Verdicts[1].Stage = StageAssign }, 1},
		{"missing verdict", func(c, r *VerdictFile) { r.Verdicts = r.Verdicts[:1] }, 1},
	} {
		c, r := ok()
		tc.edit(c, r)
		if got := Diff(m, c, r).Failures; got != tc.fails {
			t.Errorf("%s: %d failures, want %d", tc.name, got, tc.fails)
		}
	}
	c, _ := ok()
	if got := Diff(m, c, nil).Failures; got != 0 {
		t.Errorf("predicted-only: %d failures", got)
	}
}

// TestCircuitOracle solves the real R1CS for the base seal and one mutated seal. Slow (compile
// plus two solves); set DIFFHARNESS_SOLVE=1. The full corpus runs with `make diff`.
func TestCircuitOracle(t *testing.T) {
	if os.Getenv("DIFFHARNESS_SOLVE") == "" {
		t.Skip("set DIFFHARNESS_SOLVE=1 (compiles and solves the production circuit)")
	}
	base := baseSeal(t)
	o, err := NewCircuitOracle()
	if err != nil {
		t.Fatal(err)
	}
	if v := o.Decide(base, DefaultStatement); !v.Accept {
		t.Fatalf("base seal rejected: %s %s", v.Stage, v.Reason)
	}
	s, err := bump(base, QueryStart())
	if err != nil {
		t.Fatal(err)
	}
	if v := o.Decide(s, DefaultStatement); v.Accept || v.Stage != StageSolve {
		t.Fatalf("mutated seal: %+v", v)
	}
	if v := o.Decide(base, withClaim(flipBit(ClaimDigest, 0))); v.Accept || v.Stage != StageSolve {
		t.Fatalf("wrong claim digest: %+v", v)
	}
}
