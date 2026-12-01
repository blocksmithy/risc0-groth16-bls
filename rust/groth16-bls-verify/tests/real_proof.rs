//! Validates the native Rust verifier against the REAL artifacts produced by the gnark prover
//! (`groth16bls prove` over the identity_bls seal). gnark's own `groth16.Verify` accepts this
//! proof; an independent Rust verifier that ALSO accepts it - and rejects tampered / wrong-public
//! variants - demonstrates the equation is mirrored correctly (not merely accept-everything).
//!
//! `testdata/`: INSECURE dev key (`groth16bls setup --dev`) + proof of the committed seal for the
//! risc0 v3.1.0 circuit (stark-to-snark-bls tag `v3.1.0-bls.1`, `ccs_sha256`
//! 714955459003ba3ecdfad4b11136b78f1ff66ba9402501eec64c0fec5689f9e9). A fixed known-answer triple
//! only; the same files replace `risc0/groth16/testdata/bls/` in the BLS fork.

use groth16_bls_verify::{parse_proof, parse_public, parse_vk, verify, verify_portable, Error};

const VK: &[u8] = include_bytes!("../testdata/vk.portable.bin");
const PROOF: &[u8] = include_bytes!("../testdata/proof.portable.bin");
const PUBLIC: &[u8] = include_bytes!("../testdata/public.portable.bin");

#[test]
fn accepts_real_proof() {
    verify_portable(VK, PROOF, PUBLIC).expect("real gnark proof must verify");
}

#[test]
fn structure_is_as_pinned() {
    let vk = parse_vk(VK).unwrap();
    assert_eq!(vk.ic.len(), 7, "len(K)=7 (one + 5 public + 1 commitment)");
    assert_eq!(vk.commitment_keys.len(), 1, "nC=1");
    assert_eq!(vk.committed[0].len(), 0, "PublicAndCommitmentCommitted=[[]]");
    let proof = parse_proof(PROOF).unwrap();
    assert_eq!(proof.commitments.len(), 1);
    let public = parse_public(PUBLIC).unwrap();
    assert_eq!(public.len(), 5, "risc0 5-input schema");
}

#[test]
fn rejects_tampered_proof() {
    let mut bad = PROOF.to_vec();
    bad[80] ^= 0x01; // inside b_g2
    match verify_portable(VK, &bad, PUBLIC) {
        Err(Error::BadPoint(_)) | Err(Error::PairingCheckFailed) | Err(Error::CommitmentMismatch) => {}
        other => panic!("tampered proof must be rejected, got {other:?}"),
    }
}

/// The former name stays usable for one release (mithril-r0 calls it), with the same result.
#[test]
#[allow(deprecated)]
fn deprecated_verify_cardano_alias_still_verifies() {
    groth16_bls_verify::verify_cardano(VK, PROOF, PUBLIC).expect("alias must verify the real proof");
    let mut bad = PROOF.to_vec();
    bad[80] ^= 0x01;
    assert!(groth16_bls_verify::verify_cardano(VK, &bad, PUBLIC).is_err());
}

#[test]
fn rejects_wrong_public() {
    let vk = parse_vk(VK).unwrap();
    let proof = parse_proof(PROOF).unwrap();
    let mut public = parse_public(PUBLIC).unwrap();
    public[0] += bls12_381::Scalar::from(1u64); // flip one public input
    assert_eq!(
        verify(&vk, &proof, &public),
        Err(Error::PairingCheckFailed),
        "a wrong public input must fail the pairing (public binding is real)"
    );
}
