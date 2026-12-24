//! Validates the native Rust verifier against the REAL artifacts produced by the gnark prover
//! (`groth16bls prove` over the identity_bls seal). gnark's own `groth16.Verify` accepts this
//! proof; an independent Rust verifier that ALSO accepts it - and rejects tampered / wrong-public
//! variants - demonstrates the equation is mirrored correctly (not merely accept-everything).
//!
//! `testdata/`: INSECURE dev key (`groth16bls setup --dev`) + proof of the committed seal for the
//! risc0 v3.2.0 circuit (fork commit 880a2609aaa2bf222ddf08cdb411be68c5821ed9, `ccs_sha256`
//! 25c0cbfac0b766d9f55f9d966a9e5a8f8e6cb783c14943830ad81498771c8020). A fixed known-answer triple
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

/// Offsets of the key points in `testdata/vk.portable.bin` (seven K points, one commitment).
const ALPHA: usize = 0;
const BETA: usize = 48;
const GAMMA: usize = 144;
const DELTA: usize = 240;
const K0: usize = 340;
const PEDERSEN_G: usize = 680;
const PEDERSEN_GSIGMANEG: usize = 776;

/// Compressed encoding of the identity: compression and infinity flags, all else zero.
fn with_identity(at: usize, len: usize) -> Vec<u8> {
    let mut vk = VK.to_vec();
    vk[at..at + len].fill(0);
    vk[at] = 0xc0;
    vk
}

#[test]
fn rejects_a_commitment_key_at_the_identity() {
    let mut vk = with_identity(PEDERSEN_G, 96);
    vk[PEDERSEN_GSIGMANEG..PEDERSEN_GSIGMANEG + 96].fill(0);
    vk[PEDERSEN_GSIGMANEG] = 0xc0;
    assert!(matches!(parse_vk(&vk), Err(Error::DegenerateKey(_))));
    for at in [PEDERSEN_G, PEDERSEN_GSIGMANEG] {
        assert!(matches!(parse_vk(&with_identity(at, 96)), Err(Error::DegenerateKey(_))));
    }
}

#[test]
fn rejects_key_points_at_the_identity() {
    let mut cases = vec![(ALPHA, 48), (BETA, 96), (GAMMA, 96), (DELTA, 96)];
    cases.extend((0..7).map(|i| (K0 + 48 * i, 48)));
    for (at, len) in cases {
        assert!(
            matches!(parse_vk(&with_identity(at, len)), Err(Error::DegenerateKey(_))),
            "identity at offset {at}"
        );
    }
}

#[test]
fn rejects_dependent_commitment_key_points() {
    let g = VK[PEDERSEN_G..PEDERSEN_G + 96].to_vec();
    let mut same = VK.to_vec();
    same[PEDERSEN_GSIGMANEG..PEDERSEN_GSIGMANEG + 96].copy_from_slice(&g);
    assert!(matches!(parse_vk(&same), Err(Error::DegenerateKey(_))));
    // The sign flag (0x20) of the compressed encoding negates the point.
    let mut negated = same;
    negated[PEDERSEN_GSIGMANEG] ^= 0x20;
    assert!(matches!(parse_vk(&negated), Err(Error::DegenerateKey(_))));
}

/// The key's fields are public; `verify` refuses a key built around the parser the same way.
#[test]
fn verify_refuses_a_hand_built_degenerate_key() {
    let proof = parse_proof(PROOF).unwrap();
    let public = parse_public(PUBLIC).unwrap();
    let mut vk = parse_vk(VK).unwrap();
    vk.commitment_keys[0].g = bls12_381::G2Affine::identity();
    vk.commitment_keys[0].g_sigma_neg = bls12_381::G2Affine::identity();
    assert!(matches!(verify(&vk, &proof, &public), Err(Error::DegenerateKey(_))));
    let mut vk = parse_vk(VK).unwrap();
    vk.ic[3] = bls12_381::G1Affine::identity();
    assert!(matches!(verify(&vk, &proof, &public), Err(Error::DegenerateKey(_))));
}
