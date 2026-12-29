//! The verify_portable binary checks the statement for the claim digest it is given.

use std::process::Command;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata");
/// RISC0's claim digest of the receipt behind the dev proof (tests/statement.rs).
const CLAIM: &str = "f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f7";
/// The same digest with the last bit flipped.
const OTHER: &str = "f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f6";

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
fn accepts_its_statement_and_prints_it() {
    let (code, out) = run(&[&file("vk.portable.bin"), &file("proof.portable.bin"), &file("public.portable.bin"), CLAIM]);
    assert_eq!(code, 0, "{out}");
    for want in [
        CLAIM,
        "361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775",
        "b182a24d3d021653422be786870772450d060df2b675058b20e126da17144350",
        "VERIFIED",
    ] {
        assert!(out.contains(want), "{out}");
    }
}

#[test]
fn rejects_another_claim() {
    let (code, out) = run(&[&file("vk.portable.bin"), &file("proof.portable.bin"), &file("public.portable.bin"), OTHER]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("claim_digest_high"), "{out}");
}

#[test]
fn rejects_another_key() {
    let (code, out) = run(&[
        &file("small-ceremony-2026-12.vk.portable.bin"),
        &file("proof.portable.bin"),
        &file("public.portable.bin"),
        CLAIM,
    ]);
    assert_eq!(code, 1, "{out}");
}

#[test]
fn usage_errors() {
    let vk = file("vk.portable.bin");
    let proof = file("proof.portable.bin");
    let public = file("public.portable.bin");
    assert_eq!(run(&[&vk, &proof, &public]).0, 2);
    assert_eq!(run(&[&vk, &proof, &public, &CLAIM[1..]]).0, 2);
    assert_eq!(run(&[&vk, &proof, &public, &format!("+{}", &CLAIM[1..])]).0, 2);
}
