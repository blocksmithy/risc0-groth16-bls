//! Real PLONK proofs of two `identity_bls` receipts under the real key (`groth16bls setup --format
//! plonk` from the Filecoin parameters), checked against what RISC0 says about those receipts.
//!
//! - `proof` / `public`: testdata/identity_bls/seal.bin
//! - `journal-200.proof` / `journal-200.public`: the fork's fixture with a 200-byte journal
//!
//! The two `public` files are the same bytes the Groth16 prover writes for these receipts: the
//! public inputs depend on the statement only.

use plonk_bls_verify::{
    parse_proof, parse_public, parse_vk, receipt_claim_ok_digest, verify_portable, verify_receipt,
    Error, Statement,
    ALLOWED_CONTROL_ROOT_V3_2_0, BLS_IDENTITY_CONTROL_ID_V3_2_0, PINNED_VK_SHA256,
};
use sha2::{Digest, Sha256};

const VK: &[u8] = include_bytes!("../../../go/plonkbls/vk.portable.bin");
const PROOF: &[u8] = include_bytes!("../testdata/proof.portable.bin");
const PUBLIC: &[u8] = include_bytes!("../testdata/public.portable.bin");
const PROOF_200: &[u8] = include_bytes!("../testdata/journal-200.proof.portable.bin");
const PUBLIC_200: &[u8] = include_bytes!("../testdata/journal-200.public.portable.bin");

fn hex32(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64);
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

/// Values from RISC0's side, not from our prover: control root and control ID from the BLS fork's
/// `control_id.rs` (880a2609aaa2bf222ddf08cdb411be68c5821ed9, risc0 v3.2.0), the claim digests as RISC0
/// printed them when it made the seals.
fn statement(claim: &str) -> Statement {
    Statement {
        control_root: hex32("361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775"),
        claim_digest: hex32(claim),
        control_id: hex32("b182a24d3d021653422be786870772450d060df2b675058b20e126da17144350"),
    }
}

fn base() -> Statement {
    statement("f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f7")
}

fn journal_200() -> Statement {
    statement("ce35ff6196188b60dbad8f924329910775c4d052734f80748987c343321206c0")
}

#[test]
fn accepts_the_real_receipts() {
    assert_eq!(verify_receipt(VK, PROOF, &base()), Ok(()));
    assert_eq!(verify_receipt(VK, PROOF_200, &journal_200()), Ok(()));
    assert_eq!(verify_portable(VK, PROOF, PUBLIC), Ok(()));
    assert_eq!(verify_portable(VK, PROOF_200, PUBLIC_200), Ok(()));
    assert_eq!(PROOF.len(), 740);
}

/// The independent check of the byte order: RISC0's digests, split here, are what the prover wrote.
#[test]
fn split_matches_the_provers_public_inputs() {
    assert_eq!(parse_public(PUBLIC).unwrap(), base().public_inputs().unwrap());
    assert_eq!(parse_public(PUBLIC_200).unwrap(), journal_200().public_inputs().unwrap());
    assert_eq!(PUBLIC.len(), 168);
    assert_eq!(PUBLIC_200.len(), 168);
    assert_ne!(PUBLIC, PUBLIC_200);
}

/// The exported v3.2.0 constants are the fork's `control_id.rs` values, the constructor gives both
/// committed known-answer public files byte for byte, and the pinned key hash is the hash of the key
/// these tests use.
#[test]
fn v3_2_0_constructor_reproduces_the_known_answers() {
    assert_eq!(ALLOWED_CONTROL_ROOT_V3_2_0, base().control_root);
    assert_eq!(BLS_IDENTITY_CONTROL_ID_V3_2_0, base().control_id);
    for (s, file) in [(base(), PUBLIC), (journal_200(), PUBLIC_200)] {
        let made = Statement::risc0_v3_2_0(s.claim_digest);
        assert_eq!(made, s);
        let mut bytes = vec![0, 0, 0, 5, 0, 0, 0, 1];
        for x in made.public_inputs().unwrap() {
            let mut b = x.to_bytes();
            b.reverse();
            bytes.extend_from_slice(&b);
        }
        assert_eq!(bytes, file);
    }
    let sha: [u8; 32] = Sha256::digest(VK).into();
    assert_eq!(sha, PINNED_VK_SHA256);
}

#[test]
fn a_proof_does_not_serve_for_another_receipt() {
    assert!(verify_receipt(VK, PROOF, &journal_200()).is_err());
    assert!(verify_receipt(VK, PROOF_200, &base()).is_err());
}

/// The proof binds all 768 bits of the statement.
#[test]
fn rejects_every_one_bit_change_of_the_statement() {
    let mut refused_as_scalar = 0;
    for bit in 0..256 {
        for field in 0..3 {
            let mut s = base();
            let digest = match field {
                0 => &mut s.control_root,
                1 => &mut s.claim_digest,
                _ => &mut s.control_id,
            };
            digest[bit / 8] ^= 1 << (bit % 8);
            match verify_receipt(VK, PROOF, &s) {
                // The statement feeds the first challenge, so everything after it is different.
                Err(Error::AlgebraicRelation) => {}
                Err(Error::BadScalar(_)) if field == 2 => refused_as_scalar += 1,
                other => panic!("field {field}, bit {bit}: {other:?}"),
            }
        }
    }
    assert!(refused_as_scalar <= 2, "{refused_as_scalar}");
}

/// A control ID that is the right one plus r would be the same field element.
#[test]
fn rejects_a_control_id_above_the_field_order() {
    const R: &str = "01000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73"; // little-endian
    let mut s = base();
    let mut carry = 0u16;
    for (byte, r) in s.control_id.iter_mut().zip(hex32(R)) {
        let sum = u16::from(*byte) + u16::from(r) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "id + r must fit in 32 bytes for this test");
    assert!(matches!(verify_receipt(VK, PROOF, &s), Err(Error::BadScalar(_))));
}

#[test]
fn rejects_every_changed_byte() {
    for (name, file) in [("proof", PROOF), ("vk", VK), ("public", PUBLIC)] {
        for i in 0..file.len() {
            for mask in [0x01, 0x80, 0xff] {
                let mut bad = file.to_vec();
                bad[i] ^= mask;
                let got = match name {
                    "proof" => verify_portable(VK, &bad, PUBLIC),
                    "vk" => verify_portable(&bad, PROOF, PUBLIC),
                    _ => verify_portable(VK, PROOF, &bad),
                };
                assert!(got.is_err(), "{name}: byte {i} ^ {mask:#x} was accepted");
            }
        }
    }
}

/// The last two points are used in one opening each. A wrong one has to reach exactly that check, which
/// shows that both checks are made.
#[test]
fn each_opening_is_checked() {
    const OPENING: usize = 7 * 48 + 4 + 48;
    const SHIFTED: usize = OPENING + 48 + 7 * 32;
    for (at, which) in [(OPENING, "zeta"), (SHIFTED, "zeta*omega")] {
        let mut bad = PROOF.to_vec();
        bad[at..at + 48].copy_from_slice(&PROOF[..48]); // some other valid point
        assert_eq!(verify_portable(VK, &bad, PUBLIC), Err(Error::OpeningFailed(which)));
    }
}

#[test]
fn rejects_every_other_length() {
    for len in 0..PROOF.len() {
        assert!(parse_proof(&PROOF[..len]).is_err(), "proof cut to {len} bytes");
    }
    for len in 0..VK.len() {
        assert!(parse_vk(&VK[..len]).is_err(), "key cut to {len} bytes");
    }
    for len in 0..PUBLIC.len() {
        assert!(parse_public(&PUBLIC[..len]).is_err(), "public inputs cut to {len} bytes");
    }
    let longer = |b: &[u8]| [b, &[0]].concat();
    assert_eq!(parse_proof(&longer(PROOF)).err(), Some(Error::TrailingBytes("proof")));
    assert_eq!(parse_vk(&longer(VK)).err(), Some(Error::TrailingBytes("verifying key")));
    assert_eq!(parse_public(&longer(PUBLIC)).err(), Some(Error::TrailingBytes("public inputs")));
}

/// A count of 2^32 - 1 must end in an error, not in an attempt to reserve the memory.
#[test]
fn hostile_counts_are_harmless() {
    let with = |b: &[u8], at: usize| {
        let mut b = b.to_vec();
        b[at..at + 4].fill(0xff);
        b
    };
    assert!(parse_proof(&with(PROOF, 7 * 48)).is_err());
    assert!(parse_vk(&with(VK, 8 + 8 + 4 + 32 + 32 + 8 * 48)).is_err());
    assert!(parse_public(&with(PUBLIC, 0)).is_err());
}

/// Key parameters that would make the argument unsound are refused by the parser itself.
#[test]
fn rejects_unsound_key_parameters() {
    const N: usize = 8;
    const OMEGA: usize = 8 + 8 + 4;
    const SHIFT: usize = OMEGA + 32;
    let with = |at: usize, v: &[u8]| {
        let mut b = VK.to_vec();
        b[at..at + v.len()].copy_from_slice(v);
        parse_vk(&b).err()
    };
    let refused = |e: Option<Error>| matches!(e, Some(Error::UnsupportedShape(_)));
    let n = u64::from_be_bytes(VK[N..N + 8].try_into().unwrap());
    assert!(parse_vk(VK).is_ok());
    for bad in [0, 1, n - 1, n / 2, 2 * n, 1 << 33] {
        assert!(refused(with(N, &bad.to_be_bytes())), "n = {bad}");
    }
    let omega: [u8; 32] = VK[OMEGA..OMEGA + 32].try_into().unwrap();
    let mut one = [0u8; 32];
    one[31] = 1;
    for (what, bad) in [("0", [0u8; 32]), ("1", one), ("omega", omega)] {
        assert!(refused(with(SHIFT, &bad)), "coset shift {what}");
        assert!(what == "omega" || refused(with(OMEGA, &bad)), "omega = {what}");
    }
    assert!(refused(with(16, &u32::MAX.to_be_bytes())), "more public inputs than rows");
    assert!(refused(with(0, b"BLSPLNK2")), "another format version");
}

/// The image ID of the fork's `multi_test` guest at risc0 v3.2.0 (`MULTI_TEST_ID`), which made both
/// seals.
const MULTI_TEST_ID: &str = "32889299d08c20465e62ebcf1f5480d1c2bb0c4e327f1e9bfd76f040896e0101";

/// `receipt_claim_ok_digest` gives the claim digests RISC0 printed for the two seals: the base seal
/// (empty journal) and the fork's journal fixture (the 200 bytes 1, 2, ..., 200).
#[test]
fn claim_digest_matches_risc0() {
    let image_id = hex32(MULTI_TEST_ID);
    let journal: Vec<u8> = (1..=200).collect();
    assert_eq!(receipt_claim_ok_digest(image_id, &[]), base().claim_digest);
    assert_eq!(receipt_claim_ok_digest(image_id, &journal), journal_200().claim_digest);
    assert_eq!(Statement::risc0_v3_2_0_ok(image_id, &[]), base());
    assert_eq!(Statement::risc0_v3_2_0_ok(image_id, &journal), journal_200());
    assert_eq!(verify_receipt(VK, PROOF, &Statement::risc0_v3_2_0_ok(image_id, &[])), Ok(()));
    assert_eq!(verify_receipt(VK, PROOF_200, &Statement::risc0_v3_2_0_ok(image_id, &journal)), Ok(()));
    let mut shorter = journal.clone();
    shorter.pop();
    assert!(verify_receipt(VK, PROOF_200, &Statement::risc0_v3_2_0_ok(image_id, &shorter)).is_err());
    let mut other_id = image_id;
    other_id[31] ^= 0x80;
    assert!(verify_receipt(VK, PROOF_200, &Statement::risc0_v3_2_0_ok(other_id, &journal)).is_err());
}

/// A statement made with the v3.2.0 constructor, with its control root or its control ID one bit
/// off, is refused for the valid proof.
#[test]
fn rejects_a_constructed_statement_with_one_bit_of_a_constant_changed() {
    let made = Statement::risc0_v3_2_0(journal_200().claim_digest);
    assert_eq!(verify_receipt(VK, PROOF_200, &made), Ok(()));
    for bit in 0..256 {
        let mut root = made;
        root.control_root[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(verify_receipt(VK, PROOF_200, &root), Err(Error::AlgebraicRelation), "root bit {bit}");
        let mut id = made;
        id.control_id[bit / 8] ^= 1 << (bit % 8);
        assert!(
            matches!(verify_receipt(VK, PROOF_200, &id), Err(Error::AlgebraicRelation | Error::BadScalar(_))),
            "control_id bit {bit}"
        );
    }
}

/// Offsets in the pinned key: S1..S3, then Ql, Qr, Qm, Qo, Qk, nC, one (Qcp, row), [τ]₂.
const S1: usize = 8 + 8 + 4 + 32 + 32;
const QL: usize = S1 + 3 * 48;
const QCP: usize = S1 + 8 * 48 + 4;
const TAU_G2: usize = QCP + 48 + 8;

fn vk_with(at: usize, v: &[u8]) -> Vec<u8> {
    let mut b = VK.to_vec();
    b[at..at + v.len()].copy_from_slice(v);
    b
}

/// Compressed encoding of the identity: compression and infinity flags, all else zero.
fn identity<const N: usize>() -> [u8; N] {
    let mut p = [0u8; N];
    p[0] = 0xc0;
    p
}

#[test]
fn rejects_key_points_a_setup_does_not_make() {
    assert_eq!(TAU_G2 + 96, VK.len());
    let degenerate = |b: &[u8]| matches!(parse_vk(b), Err(Error::DegenerateKey(_)));
    for at in [S1, S1 + 48, S1 + 96, QCP] {
        assert!(degenerate(&vk_with(at, &identity::<48>())), "identity at {at}");
    }
    assert!(degenerate(&vk_with(TAU_G2, &identity::<96>())));
    let one = bls12_381::G2Affine::generator();
    assert!(degenerate(&vk_with(TAU_G2, &one.to_compressed())));
    assert!(degenerate(&vk_with(TAU_G2, &(-one).to_compressed())));
    // A zero gate selector is a legitimate circuit: the key parses and the proof fails.
    for at in (0..5).map(|i| QL + 48 * i) {
        let vk = vk_with(at, &identity::<48>());
        assert!(parse_vk(&vk).is_ok(), "selector at {at}");
        assert!(verify_portable(&vk, PROOF, PUBLIC).is_err(), "selector at {at}");
    }
}
