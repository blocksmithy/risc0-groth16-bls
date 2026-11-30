package keys

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// TestKeySetRecordsConsistent checks every key-set in the manifest - active or revoked - against the
// committed (embedded) verifying key: the vk.bin must match the fingerprint the manifest declares,
// and the metadata a consumer relies on must be present. This is what binds the binary to the
// published keys: if a committed vk.bin were swapped, or a manifest fingerprint edited, this fails.
func TestKeySetRecordsConsistent(t *testing.T) {
	m, err := Load()
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	if len(m.KeySets) == 0 {
		t.Fatal("manifest records no key-sets")
	}
	for name, k := range m.KeySets {
		vk, err := k.VKBytes()
		if err != nil {
			t.Fatalf("read embedded vk for %q: %v", name, err)
		}
		sum := sha256.Sum256(vk)
		if got := hex.EncodeToString(sum[:]); got != k.VKFingerprintSHA256 {
			t.Fatalf("committed vk for %q does not match manifest fingerprint:\n  vk.bin sha256 = %s\n  manifest      = %s",
				name, got, k.VKFingerprintSHA256)
		}
		for field, v := range map[string]string{
			"vk_gate_sha256": k.VKGateSHA256, "ccs_sha256": k.CCSSHA256, "pk_sha256": k.PKSHA256, "pk_url": k.PKURL, "ccs_url": k.CCSURL,
		} {
			if v == "" {
				t.Errorf("key-set %q is missing %s", name, field)
			}
		}
	}
}

// TestResolveRefusesRevokedAndInactive: a revoked key-set never resolves (by name or as active), and
// with no active key-set the default resolution fails closed instead of falling back to any key.
func TestResolveRefusesRevokedAndInactive(t *testing.T) {
	m, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range m.KeySets {
		if k.Revoked == "" {
			continue
		}
		if _, err := m.Resolve(name); err == nil {
			t.Errorf("revoked key-set %q resolved", name)
		}
		if m.Active == name {
			t.Errorf("revoked key-set %q is the active one", name)
		}
	}
	ks, err := m.Resolve("")
	if m.Active == "" {
		if err == nil {
			t.Fatalf("no active key-set, but Resolve(\"\") returned %q", ks.Name)
		}
		return
	}
	if err != nil {
		t.Fatalf("active key-set %q does not resolve: %v", m.Active, err)
	}
}

// TestRevocationIsEnforced exercises Resolve on a synthetic manifest, so the fail-closed behavior is
// tested independently of the committed manifest's current state.
func TestRevocationIsEnforced(t *testing.T) {
	m := &Manifest{
		Active: "good",
		KeySets: map[string]KeySet{
			"good":    {Name: "good"},
			"revoked": {Name: "revoked", Revoked: "test"},
		},
	}
	if _, err := m.Resolve(""); err != nil {
		t.Fatalf("active non-revoked key-set refused: %v", err)
	}
	if _, err := m.Resolve("revoked"); err == nil {
		t.Fatal("revoked key-set resolved by name")
	}
	m.Active = "revoked"
	if _, err := m.Resolve(""); err == nil {
		t.Fatal("revoked key-set resolved as the active one")
	}
	m.Active = ""
	if _, err := m.Resolve(""); err == nil {
		t.Fatal("Resolve(\"\") succeeded with no active key-set")
	}
}

// TestResolveUnknown reports unknown key-sets rather than silently falling back.
func TestResolveUnknown(t *testing.T) {
	m, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Resolve("does-not-exist"); err == nil {
		t.Fatal("expected an error resolving an unknown key-set")
	}
}
