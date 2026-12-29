// Thin CLI over the native verifier, for checking a fresh proof independently of gnark. It checks
// that the proof proves the risc0 v3.2.0 statement with the given claim digest (verify_receipt with
// Statement::risc0_v3_2_0), that the public-input file holds the same five values, and that the
// verifying key is the pinned one (PINNED_VK_SHA256) unless --any-key is given.
//
//   verify_portable [--any-key] <vk.portable.bin> <proof.portable.bin> <public.portable.bin> <claim_digest>
//
// claim_digest is the expected ReceiptClaim digest, 64 hex digits as RISC Zero prints it:
// ReceiptClaim::ok(image_id, journal).digest().
//
// Exit: 0 = accepted, 1 = rejected (bad proof, not a proof of this statement, or another key),
// 2 = usage / IO error.

use std::process::ExitCode;

use plonk_bls_verify::{parse_public, verify_receipt, Statement, PINNED_VK_SHA256};
use sha2::{Digest, Sha256};

const NAMES: [&str; 5] = [
    "control_root_low",
    "control_root_high",
    "claim_digest_low",
    "claim_digest_high",
    "control_id",
];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse_digest(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let any_key = args.iter().any(|a| a == "--any-key");
    args.retain(|a| a != "--any-key");
    if args.len() != 4 {
        eprintln!(
            "usage: verify_portable [--any-key] <vk.portable.bin> <proof.portable.bin> <public.portable.bin> <claim_digest>"
        );
        return ExitCode::from(2);
    }
    let Some(claim) = parse_digest(&args[3]) else {
        eprintln!("claim_digest must be 64 hex digits, got {:?}", args[3]);
        return ExitCode::from(2);
    };
    let mut files = Vec::new();
    for path in &args[..3] {
        match std::fs::read(path) {
            Ok(b) => files.push(b),
            Err(e) => {
                eprintln!("read {path}: {e}");
                return ExitCode::from(2);
            }
        }
    }
    let (vk, proof, public) = (&files[0], &files[1], &files[2]);

    let statement = Statement::risc0_v3_2_0(claim);
    println!("statement (risc0 v3.2.0 identity_bls receipt):");
    println!("  control_root  {}", hex(&statement.control_root));
    println!("  claim_digest  {}", hex(&statement.claim_digest));
    println!("  control_id    {}", hex(&statement.control_id));

    let vk_sha: [u8; 32] = Sha256::digest(vk).into();
    if vk_sha == PINNED_VK_SHA256 {
        println!("verifying key sha256 {} (the pinned key)", hex(&vk_sha));
    } else if any_key {
        println!("verifying key sha256 {} (NOT the pinned key; --any-key)", hex(&vk_sha));
    } else {
        eprintln!(
            "REJECTED: verifying key sha256 {} is not the pinned key {}; pass --any-key to use it",
            hex(&vk_sha),
            hex(&PINNED_VK_SHA256)
        );
        return ExitCode::FAILURE;
    }

    let expected = match statement.public_inputs() {
        Ok(x) => x,
        Err(e) => {
            eprintln!("REJECTED: {e:?}");
            return ExitCode::FAILURE;
        }
    };
    match parse_public(public) {
        Ok(got) if got.len() == expected.len() => {
            if let Some(i) = (0..expected.len()).find(|&i| got[i] != expected[i]) {
                eprintln!(
                    "REJECTED: {} holds another statement: public input {i} ({}) differs",
                    args[2], NAMES[i]
                );
                return ExitCode::FAILURE;
            }
        }
        Ok(got) => {
            eprintln!("REJECTED: {} holds {} public inputs, not 5", args[2], got.len());
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("REJECTED: {}: {e:?}", args[2]);
            return ExitCode::FAILURE;
        }
    }

    match verify_receipt(vk, proof, &statement) {
        Ok(()) => {
            println!(
                "VERIFIED: native Rust BLS12-381 PLONK verify accepted the proof for this statement \
                 under this key; the public-input file holds the same statement"
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("REJECTED: {e:?}");
            ExitCode::FAILURE
        }
    }
}
