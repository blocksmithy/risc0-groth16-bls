package diffharness

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The statement both oracles judge every seal against: the risc0 v3.2.0 control root, the BLS
// identity control id, and the claim digest of the receipt the committed seal proves (the
// "FIXTURE KAT" of the fork's dump_identity_bls_fixture run that wrote seal.bin; also pinned in
// go/stark/claim_test.go). The circuit oracle takes the control root and control id from go/stark
// (claim.go) and the Rust oracle from the fork's control_id.rs; ControlRoot and ControlID here are
// informative and are compared with both.
const (
	ClaimDigest = "f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f7"
	ControlRoot = "361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775"
	ControlID   = "b182a24d3d021653422be786870772450d060df2b675058b20e126da17144350"
)

// ManifestVersion changes whenever the manifest or verdict format changes.
const ManifestVersion = 2

// Statement is what a relying party checks a seal against (hex RISC0 digests). A case without its
// own statement uses the manifest's.
type Statement struct {
	ClaimDigest string `json:"claim_digest"`
	ControlRoot string `json:"control_root"`
	ControlID   string `json:"control_id"`
}

// DefaultStatement is the statement of the committed seal.
var DefaultStatement = Statement{ClaimDigest: ClaimDigest, ControlRoot: ControlRoot, ControlID: ControlID}

// Manifest describes a generated corpus directory: <dir>/manifest.json + <dir>/seals/<file>.
type Manifest struct {
	Version    int    `json:"version"`
	BaseSHA256 string `json:"base_sha256"`
	Statement
	Extras []ExtraSeal    `json:"extras,omitempty"`
	Cases  []ManifestCase `json:"cases"`
}

// LoadedExtra is an extra valid seal read from disk, with the tag its case ids get.
type LoadedExtra struct {
	ExtraSeal
	Tag  string
	Seed uint64
	Seal []uint32
}

// LoadExtras reads an extra.json (tools/gen_extra_seals.sh) and the seals it lists (paths relative
// to it), checking each seal's SHA-256.
func LoadExtras(path string) ([]LoadedExtra, error) {
	var set ExtraSet
	if err := readJSON(path, &set); err != nil {
		return nil, err
	}
	var out []LoadedExtra
	for i, e := range set.Seals {
		seal, sum, err := ReadSealFile(filepath.Join(filepath.Dir(path), e.File))
		if err != nil {
			return nil, err
		}
		if sum != e.SHA256 {
			return nil, fmt.Errorf("%s: sha256 %s, extra.json says %s", e.File, sum, e.SHA256)
		}
		out = append(out, LoadedExtra{ExtraSeal: e, Tag: fmt.Sprintf("x%d", i+1),
			Seed: randomSeed + uint64(i+1), Seal: seal})
	}
	return out, nil
}

// StatementFor returns the statement a case is judged against.
func (m *Manifest) StatementFor(c *ManifestCase) Statement {
	if c.Statement != nil {
		return *c.Statement
	}
	return m.Statement
}

// ManifestCase is a Case with the file its seal was written to and that file's SHA-256.
type ManifestCase struct {
	Case
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// Verdict is one oracle's decision on one case. SHA256 is the hash of the bytes the oracle read,
// so the differ can check that both oracles judged the same input.
type Verdict struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
	Accept bool   `json:"accept"`
	Stage  string `json:"stage,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// VerdictFile is an oracle's output for a whole corpus.
type VerdictFile struct {
	Version    int               `json:"version"`
	Oracle     string            `json:"oracle"`
	Provenance map[string]string `json:"provenance,omitempty"`
	Verdicts   []Verdict         `json:"verdicts"`
}

func sealBytes(s []uint32) []byte {
	b := make([]byte, 4*len(s))
	for i, w := range s {
		binary.LittleEndian.PutUint32(b[4*i:], w)
	}
	return b
}

// ReadSealFile reads a seal file (little-endian u32 words, the format of seal.bin) and returns its
// words and the SHA-256 of the bytes read. A length that is not a multiple of 4 is an error.
func ReadSealFile(path string) ([]uint32, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	if len(b)%4 != 0 {
		return nil, hex.EncodeToString(sum[:]), fmt.Errorf("seal file is %d bytes, not a multiple of 4", len(b))
	}
	w := make([]uint32, len(b)/4)
	for i := range w {
		w[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	return w, hex.EncodeToString(sum[:]), nil
}

// WriteCorpus generates the corpus from base and the extra valid seals and writes it to dir (which
// must not already contain a manifest).
func WriteCorpus(dir string, base []uint32, extras []LoadedExtra) (*Manifest, error) {
	if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err == nil {
		return nil, fmt.Errorf("%s already holds a corpus", dir)
	}
	cases, err := Generate(base)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, c := range cases {
		seen[c.ID] = true
	}
	for _, x := range extras {
		xc, err := GenerateExtra(x.Tag, x.Seed, x.Seal, x.ClaimDigest)
		if err != nil {
			return nil, err
		}
		for _, c := range xc {
			if seen[c.ID] {
				return nil, fmt.Errorf("duplicate case id %s", c.ID)
			}
			seen[c.ID] = true
		}
		cases = append(cases, xc...)
	}
	if err := os.MkdirAll(filepath.Join(dir, "seals"), 0o755); err != nil {
		return nil, err
	}
	baseSum := sha256.Sum256(sealBytes(base))
	m := &Manifest{Version: ManifestVersion, BaseSHA256: hex.EncodeToString(baseSum[:]),
		Statement: DefaultStatement}
	for _, x := range extras {
		m.Extras = append(m.Extras, x.ExtraSeal)
	}
	for _, c := range cases {
		b := sealBytes(c.Seal)
		sum := sha256.Sum256(b)
		file := filepath.Join("seals", strings.ReplaceAll(c.ID, "/", "__")+".bin")
		if err := os.WriteFile(filepath.Join(dir, file), b, 0o644); err != nil {
			return nil, err
		}
		m.Cases = append(m.Cases, ManifestCase{Case: c, File: file, SHA256: hex.EncodeToString(sum[:])})
	}
	return m, writeJSON(filepath.Join(dir, "manifest.json"), m)
}

// ReadManifest reads <dir>/manifest.json.
func ReadManifest(dir string) (*Manifest, error) {
	var m Manifest
	if err := readJSON(filepath.Join(dir, "manifest.json"), &m); err != nil {
		return nil, err
	}
	if m.Version != ManifestVersion {
		return nil, fmt.Errorf("manifest version %d, expected %d", m.Version, ManifestVersion)
	}
	return &m, nil
}

// ReadVerdicts reads an oracle's verdict file.
func ReadVerdicts(path string) (*VerdictFile, error) {
	var v VerdictFile
	if err := readJSON(path, &v); err != nil {
		return nil, err
	}
	if v.Version != ManifestVersion {
		return nil, fmt.Errorf("%s: verdict version %d, expected %d", path, v.Version, ManifestVersion)
	}
	return &v, nil
}

// WriteVerdicts writes an oracle's verdict file.
func WriteVerdicts(path string, v *VerdictFile) error { return writeJSON(path, v) }

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
