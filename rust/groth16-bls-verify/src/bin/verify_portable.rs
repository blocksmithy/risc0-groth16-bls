// Thin CLI over the native verifier. It checks that the proof proves the risc0 v3.2.0 statement with
// the given claim digest (verify_receipt with Statement::risc0_v3_2_0), and that the public-input file
// holds the same five values. Used by the full-pipeline e2e (tools/pipeline_e2e.sh) to confirm an
// independent verifier accepts a freshly-proved seal; an on-chain verifier checks the same equation.
//
//   verify_portable <vk.portable.bin> <proof.portable.bin> <public.portable.bin> <claim_digest>
//
// claim_digest is the expected ReceiptClaim digest, 64 hex digits as RISC Zero prints it:
// ReceiptClaim::ok(image_id, journal).digest(). The verifying key has to be one the caller trusts;
// its SHA-256 is printed.
//
// Exit: 0 = accepted, 1 = rejected (bad proof, or not a proof of this statement), 2 = usage / IO error.

use std::process::ExitCode;

use groth16_bls_verify::{parse_public, verify_receipt, Statement};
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
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!(
            "usage: verify_portable <vk.portable.bin> <proof.portable.bin> <public.portable.bin> <claim_digest>"
        );
        return ExitCode::from(2);
    }
    let Some(claim) = parse_digest(&args[4]) else {
        eprintln!("claim_digest must be 64 hex digits, got {:?}", args[4]);
        return ExitCode::from(2);
    };
    let read = |label: &str, path: &str| match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("read {label} ({path}): {e}");
            std::process::exit(2);
        }
    };
    let vk = read("vk", &args[1]);
    let proof = read("proof", &args[2]);
    let public = read("public", &args[3]);

    let statement = Statement::risc0_v3_2_0(claim);
    println!("statement (risc0 v3.2.0 identity_bls receipt):");
    println!("  control_root  {}", hex(&statement.control_root));
    println!("  claim_digest  {}", hex(&statement.claim_digest));
    println!("  control_id    {}", hex(&statement.control_id));
    println!("verifying key sha256 {}", hex(&Sha256::digest(&vk)));

    let expected = match statement.public_inputs() {
        Ok(x) => x,
        Err(e) => {
            eprintln!("REJECTED: {e:?}");
            return ExitCode::FAILURE;
        }
    };
    match parse_public(&public) {
        Ok(got) if got.len() == expected.len() => {
            if let Some(i) = (0..expected.len()).find(|&i| got[i] != expected[i]) {
                eprintln!(
                    "REJECTED: {} holds another statement: public input {i} ({}) differs",
                    args[3], NAMES[i]
                );
                return ExitCode::FAILURE;
            }
        }
        Ok(got) => {
            eprintln!("REJECTED: {} holds {} public inputs, not 5", args[3], got.len());
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("REJECTED: {}: {e:?}", args[3]);
            return ExitCode::FAILURE;
        }
    }

    match verify_receipt(&vk, &proof, &statement) {
        Ok(()) => {
            println!(
                "VERIFIED: native Rust BLS12-381 Groth16 verify accepted the proof for this statement \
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
