//! What a verified receipt says, and what a hostile proof can do. Ported from the BLS fork's
//! `risc0/groth16/src/verify_bls.rs` at v3.1.0-bls.3 (ec4dca464cef56db5aaf1f2628c75e3bcff02222), with
//! every bit of all three digests flipped instead of the claim's only.
//!
//! Two proofs of two `identity_bls` receipts, under two keys:
//! - `vk` / `proof` / `public`: the INSECURE dev key of the risc0 v3.2.0 circuit (see
//!   tests/real_proof.rs), proving the v3.2.0 receipt [`statement`];
//! - `small-ceremony-2026-12.*`: the ceremony key. It is REVOKED, because its circuit embeds the risc0
//!   v3.1.0 tables (GHSA-2hwm-f3w3-mqh4). Here it is only a second key, proving the v3.1.0 receipt
//!   [`statement_v310`].

use bls12_381::{G1Affine, G1Projective, G2Affine, G2Projective, Scalar};
use groth16_bls_verify::{
    parse_proof, parse_public, parse_vk, receipt_claim_ok_digest, verify, verify_portable,
    verify_receipt, Error, Statement, ALLOWED_CONTROL_ROOT_V3_2_0, BLS_IDENTITY_CONTROL_ID_V3_2_0,
};

const VK: &[u8] = include_bytes!("../testdata/vk.portable.bin");
const PROOF: &[u8] = include_bytes!("../testdata/proof.portable.bin");
const PUBLIC: &[u8] = include_bytes!("../testdata/public.portable.bin");
const CEREMONY_VK: &[u8] = include_bytes!("../testdata/small-ceremony-2026-12.vk.portable.bin");
const CEREMONY_PROOF: &[u8] = include_bytes!("../testdata/small-ceremony-2026-12.proof.portable.bin");

fn hex32(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64);
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

/// The receipt behind the dev proof, with values from RISC0's side and not from our prover: the first
/// and the last from the fork's `control_id.rs`, the claim digest as RISC0 printed it when it made the
/// seal (go/stark/claim_test.go). All from 880a2609aaa2bf222ddf08cdb411be68c5821ed9, risc0 v3.2.0
/// (`control_id.rs` is the same at 4bd99aefa17cae1fa5e3a099123a2f7e11ecfca8).
fn statement() -> Statement {
    Statement {
        control_root: hex32("361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775"),
        claim_digest: hex32("f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f7"),
        control_id: hex32("b182a24d3d021653422be786870772450d060df2b675058b20e126da17144350"),
    }
}

/// The receipt behind the revoked ceremony key's proof, the same way: all from
/// 0ad5251a8573b7620f74ae0fe6fe292b91d12eac, risc0 v3.1.0.
fn statement_v310() -> Statement {
    Statement {
        control_root: hex32("e6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d"),
        claim_digest: hex32("c6fa1f400c3a610f31cefbad06493e283ff6c1b50fc6fb9d526be2bc70e94e7f"),
        control_id: hex32("acb4279b0e36f4c80040b8f019ebf13b751b6afeede44e5d320dbd3811e8070d"),
    }
}

/// The independent check of the byte order: RISC0's digests, split here, are the public inputs that
/// the Go prover wrote.
#[test]
fn split_matches_real_proof_publics() {
    assert_eq!(parse_public(PUBLIC).unwrap(), statement().public_inputs().unwrap());
}

/// The exported v3.2.0 constants are the fork's `control_id.rs` values, and the constructor gives the
/// committed known-answer public file byte for byte.
#[test]
fn v3_2_0_constructor_reproduces_the_known_answer() {
    assert_eq!(ALLOWED_CONTROL_ROOT_V3_2_0, statement().control_root);
    assert_eq!(BLS_IDENTITY_CONTROL_ID_V3_2_0, statement().control_id);
    let s = Statement::risc0_v3_2_0(statement().claim_digest);
    assert_eq!(s, statement());
    let mut bytes = vec![0, 0, 0, 5, 0, 0, 0, 1];
    for x in s.public_inputs().unwrap() {
        let mut b = x.to_bytes();
        b.reverse();
        bytes.extend_from_slice(&b);
    }
    assert_eq!(bytes, PUBLIC);
    assert_eq!(verify_receipt(VK, PROOF, &s), Ok(()));
    // The revoked v3.1.0 ceremony proof is not a proof of any v3.2.0 statement.
    let old = Statement::risc0_v3_2_0(statement_v310().claim_digest);
    assert_eq!(verify_receipt(CEREMONY_VK, CEREMONY_PROOF, &old), Err(Error::PairingCheckFailed));
}

/// The image ID of the fork's `multi_test` guest at risc0 v3.2.0 (`MULTI_TEST_ID`), which made both
/// seals of the known answers.
const MULTI_TEST_ID: &str = "32889299d08c20465e62ebcf1f5480d1c2bb0c4e327f1e9bfd76f040896e0101";

/// `receipt_claim_ok_digest` gives the claim digests RISC0 printed for the two seals: the base seal
/// (empty journal, testdata/identity_bls/journal.bin) and the fork's journal fixture (the 200 bytes
/// 1, 2, ..., 200).
#[test]
fn claim_digest_matches_risc0() {
    let image_id = hex32(MULTI_TEST_ID);
    assert_eq!(receipt_claim_ok_digest(image_id, &[]), statement().claim_digest);
    let journal: Vec<u8> = (1..=200).collect();
    assert_eq!(
        receipt_claim_ok_digest(image_id, &journal),
        hex32("ce35ff6196188b60dbad8f924329910775c4d052734f80748987c343321206c0")
    );
    assert_eq!(Statement::risc0_v3_2_0_ok(image_id, &[]), statement());
    assert_eq!(verify_receipt(VK, PROOF, &Statement::risc0_v3_2_0_ok(image_id, &[])), Ok(()));
    // Another journal or another image ID is another statement.
    assert!(verify_receipt(VK, PROOF, &Statement::risc0_v3_2_0_ok(image_id, &[0])).is_err());
    let mut other_id = image_id;
    other_id[0] ^= 1;
    assert!(verify_receipt(VK, PROOF, &Statement::risc0_v3_2_0_ok(other_id, &[])).is_err());
}

/// A statement made with the v3.2.0 constructor, with its control root or its control ID one bit
/// off, is refused for the valid proof.
#[test]
fn rejects_a_constructed_statement_with_one_bit_of_a_constant_changed() {
    let made = Statement::risc0_v3_2_0(statement().claim_digest);
    assert_eq!(verify_receipt(VK, PROOF, &made), Ok(()));
    for bit in 0..256 {
        let mut root = made;
        root.control_root[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(verify_receipt(VK, PROOF, &root), Err(Error::PairingCheckFailed), "root bit {bit}");
        let mut id = made;
        id.control_id[bit / 8] ^= 1 << (bit % 8);
        assert!(
            matches!(verify_receipt(VK, PROOF, &id), Err(Error::PairingCheckFailed | Error::BadScalar(_))),
            "control_id bit {bit}"
        );
    }
}

#[test]
fn accepts_the_real_receipt_under_its_own_key() {
    assert_eq!(verify_receipt(VK, PROOF, &statement()), Ok(()));
    assert_eq!(verify_receipt(CEREMONY_VK, CEREMONY_PROOF, &statement_v310()), Ok(()));
}

/// All five public inputs differ between the v3.1.0 and the v3.2.0 receipt, so neither proof serves
/// for the other receipt, not even under its own key.
#[test]
fn a_proof_does_not_serve_for_the_other_version() {
    let (new, old) = (statement().public_inputs().unwrap(), statement_v310().public_inputs().unwrap());
    assert!(new.iter().zip(&old).all(|(a, b)| a != b));
    assert_eq!(verify_receipt(VK, PROOF, &statement_v310()), Err(Error::PairingCheckFailed));
    assert_eq!(
        verify_receipt(CEREMONY_VK, CEREMONY_PROOF, &statement()),
        Err(Error::PairingCheckFailed)
    );
}

/// Keys are not interchangeable: no proof verifies under the other key, for either receipt.
#[test]
fn keys_do_not_cross_verify() {
    for (vk, proof) in [(VK, CEREMONY_PROOF), (CEREMONY_VK, PROOF)] {
        for s in [statement(), statement_v310()] {
            let got = verify_receipt(vk, proof, &s);
            assert!(
                matches!(got, Err(Error::PokCheckFailed | Error::PairingCheckFailed)),
                "{got:?}"
            );
        }
    }
}

/// The proof binds all 768 bits of the statement.
#[test]
fn rejects_every_one_bit_change_of_the_statement() {
    let mut refused_as_scalar = 0;
    for bit in 0..256 {
        for field in 0..3 {
            let mut s = statement();
            let digest = match field {
                0 => &mut s.control_root,
                1 => &mut s.claim_digest,
                _ => &mut s.control_id,
            };
            digest[bit / 8] ^= 1 << (bit % 8);
            match verify_receipt(VK, PROOF, &s) {
                Err(Error::PairingCheckFailed) => {}
                // Only control_id is one field element, so only there can a flip reach r or above.
                Err(Error::BadScalar(_)) if field == 2 => refused_as_scalar += 1,
                other => panic!("field {field}, bit {bit}: {other:?}"),
            }
        }
    }
    assert!(refused_as_scalar <= 2, "{refused_as_scalar} control_id flips never reached the pairing");
}

/// A control ID that is the right one plus r would be the same field element. It must be refused, or
/// two statements would be equal.
#[test]
fn rejects_a_control_id_above_the_field_order() {
    const R: &str = "01000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73"; // little-endian
    let mut s = statement();
    let mut carry = 0u16;
    for (byte, r) in s.control_id.iter_mut().zip(hex32(R)) {
        let sum = u16::from(*byte) + u16::from(r) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "id + r must fit in 32 bytes for this test");
    assert!(matches!(verify_receipt(VK, PROOF, &s), Err(Error::BadScalar(_))));
}

/// No change of one byte, no shorter and no longer seal is accepted, and none panics.
#[test]
fn rejects_every_changed_proof() {
    let s = statement();
    assert_eq!(verify_receipt(VK, PROOF, &s), Ok(()));
    for i in 0..PROOF.len() {
        for mask in [0x01, 0x80, 0xff] {
            let mut bad = PROOF.to_vec();
            bad[i] ^= mask;
            assert!(verify_receipt(VK, &bad, &s).is_err(), "byte {i} ^ {mask:#x} was accepted");
        }
    }
    for len in 0..PROOF.len() {
        assert!(verify_receipt(VK, &PROOF[..len], &s).is_err(), "cut to {len} bytes was accepted");
    }
}

#[test]
fn rejects_trailing_bytes() {
    let longer = |b: &[u8]| [b, &[0]].concat();
    assert_eq!(
        verify_portable(VK, &longer(PROOF), PUBLIC),
        Err(Error::TrailingBytes("proof"))
    );
    assert_eq!(
        verify_portable(&longer(VK), PROOF, PUBLIC),
        Err(Error::TrailingBytes("verifying key"))
    );
    assert_eq!(
        verify_portable(VK, PROOF, &longer(PUBLIC)),
        Err(Error::TrailingBytes("public inputs"))
    );
}

#[test]
fn rejects_a_shortened_key() {
    for len in 0..VK.len() {
        assert!(verify_receipt(&VK[..len], PROOF, &statement()).is_err(), "cut to {len} bytes");
    }
}

/// `Proof`'s fields are public, so `verify` must not trust that they belong together.
#[test]
fn rejects_a_hand_built_proof_with_another_hash_input() {
    let vk = parse_vk(VK).unwrap();
    let public = statement().public_inputs().unwrap();

    let mut other = parse_proof(PROOF).unwrap();
    other.commitments_uncompressed[0] = G1Affine::generator().to_uncompressed();
    assert_eq!(verify(&vk, &other, &public), Err(Error::CommitmentMismatch));

    let mut missing = parse_proof(PROOF).unwrap();
    missing.commitments_uncompressed.clear();
    assert!(matches!(verify(&vk, &missing, &public), Err(Error::UnsupportedShape(_))));
}

/// Not a defect but a property of Groth16 that callers have to know (see the crate documentation):
/// from a valid proof anyone can make another one of the same statement, (A, B) -> (kA, B/k).
#[test]
fn a_rerandomized_proof_is_valid_too() {
    let mut p = parse_proof(PROOF).unwrap();
    let k = Scalar::from(7u64);
    p.a = G1Affine::from(G1Projective::from(p.a) * k);
    p.b = G2Affine::from(G2Projective::from(p.b) * k.invert().unwrap());
    let mut bytes = PROOF.to_vec();
    bytes[..48].copy_from_slice(&p.a.to_compressed());
    bytes[48..144].copy_from_slice(&p.b.to_compressed());
    assert_ne!(bytes, PROOF);
    assert_eq!(verify_receipt(VK, &bytes, &statement()), Ok(()));
}
