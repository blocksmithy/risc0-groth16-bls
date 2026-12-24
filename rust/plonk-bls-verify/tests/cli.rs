//! The verify_portable binary checks the statement for the claim digest it is given, and the key
//! against the pinned one unless --any-key is given.

use std::process::Command;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata");
const VK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../go/plonkbls/vk.portable.bin");
/// RISC0's claim digests of the two receipts (tests/receipt.rs).
const CLAIM: &str = "f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f7";
const CLAIM_200: &str = "ce35ff6196188b60dbad8f924329910775c4d052734f80748987c343321206c0";

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_verify_portable"))
        .args(args)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code().unwrap(), text)
}

fn file(name: &str) -> String {
    format!("{DIR}/{name}")
}

#[test]
fn accepts_its_statement_under_the_pinned_key() {
    let (code, out) = run(&[VK, &file("proof.portable.bin"), &file("public.portable.bin"), CLAIM]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("(the pinned key)") && out.contains(CLAIM), "{out}");
    let (code, out) = run(&[
        VK,
        &file("journal-200.proof.portable.bin"),
        &file("journal-200.public.portable.bin"),
        CLAIM_200,
    ]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn rejects_another_claim() {
    // The public file of the other receipt is refused by name before the proof is checked.
    let (code, out) = run(&[VK, &file("proof.portable.bin"), &file("public.portable.bin"), CLAIM_200]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("claim_digest_low"), "{out}");
    // A public file that matches the claim does not make a proof of another receipt pass.
    let (code, out) = run(&[VK, &file("proof.portable.bin"), &file("journal-200.public.portable.bin"), CLAIM_200]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("REJECTED"), "{out}");
}

#[test]
fn another_key_needs_any_key() {
    // The pinned key with one byte appended has another hash.
    let dir = std::env::temp_dir().join(format!("plonk-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let other = dir.join("vk.portable.bin");
    let mut vk = std::fs::read(VK).unwrap();
    vk.push(0); // a trailing byte: another file, which the parser refuses as well
    std::fs::write(&other, &vk).unwrap();
    let other = other.to_str().unwrap();
    let (code, out) = run(&[other, &file("proof.portable.bin"), &file("public.portable.bin"), CLAIM]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("not the pinned key"), "{out}");
    let (code, out) = run(&["--any-key", other, &file("proof.portable.bin"), &file("public.portable.bin"), CLAIM]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("NOT the pinned key") && out.contains("TrailingBytes"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn usage_errors() {
    let proof = file("proof.portable.bin");
    let public = file("public.portable.bin");
    assert_eq!(run(&[VK, &proof, &public]).0, 2);
    assert_eq!(run(&[VK, &proof, &public, &CLAIM[1..]]).0, 2);
}
