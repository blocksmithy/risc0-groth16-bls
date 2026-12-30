package keys_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"

	"github.com/blocksmithy/risc0-groth16-bls/go/keys"
	"github.com/blocksmithy/risc0-groth16-bls/go/serialize"
)

// TestGateMatchesEmbeddedVK binds each key-set's vk_gate_sha256 to its committed keys: the embedded
// vk.bin must parse completely, its canonical portable-v2 encoding (what groth16bls prove pins and
// what the receipt's verifier parameters are taken over) must hash to the manifest's gate value, and
// the committed vk.portable.bin next to it must be exactly those bytes. The prover checks the gate
// at run time; this catches a wrong manifest entry before release.
func TestGateMatchesEmbeddedVK(t *testing.T) {
	m, err := keys.Load()
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	for name, ks := range m.KeySets {
		raw, err := ks.VKBytes()
		if err != nil {
			t.Fatalf("read embedded vk for %q: %v", name, err)
		}
		vk := groth16.NewVerifyingKey(ecc.BLS12_381)
		n, err := vk.ReadFrom(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("parse embedded vk for %q: %v", name, err)
		}
		if int(n) != len(raw) {
			t.Fatalf("embedded vk for %q: parse consumed %d of %d bytes", name, n, len(raw))
		}
		var portable bytes.Buffer
		if err := serialize.EncodePortableVK(&portable, vk.(*groth16bls.VerifyingKey)); err != nil {
			t.Fatalf("encode portable vk for %q: %v", name, err)
		}
		sum := sha256.Sum256(portable.Bytes())
		if got := hex.EncodeToString(sum[:]); got != ks.VKGateSHA256 {
			t.Errorf("key-set %q: sha256(portable(vk.bin)) = %s, manifest vk_gate_sha256 = %s",
				name, got, ks.VKGateSHA256)
		}
		committed, err := os.ReadFile(filepath.Join(name, "vk.portable.bin"))
		if err != nil {
			t.Fatalf("read committed vk.portable.bin for %q: %v", name, err)
		}
		if !bytes.Equal(committed, portable.Bytes()) {
			t.Errorf("key-set %q: committed vk.portable.bin differs from the encoding of vk.bin", name)
		}
	}
}
