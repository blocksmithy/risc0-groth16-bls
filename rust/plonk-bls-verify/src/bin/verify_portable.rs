// Thin CLI over the native verifier, for checking a fresh proof independently of gnark.
//
// It checks the proof only: the public inputs are taken from the file as they are. To check what was
// proven, use the library's verify_receipt.
//
//   verify_portable <vk.portable.bin> <proof.portable.bin> <public.portable.bin>
//
// Exit: 0 = accepted, 1 = rejected (bad/tampered proof), 2 = usage / IO error.

use std::process::ExitCode;

use plonk_bls_verify::verify_portable;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: verify_portable <vk.portable.bin> <proof.portable.bin> <public.portable.bin>");
        return ExitCode::from(2);
    }
    let mut files = Vec::new();
    for path in &args[1..] {
        match std::fs::read(path) {
            Ok(b) => files.push(b),
            Err(e) => {
                eprintln!("read {path}: {e}");
                return ExitCode::from(2);
            }
        }
    }
    match verify_portable(&files[0], &files[1], &files[2]) {
        Ok(()) => {
            println!(
                "VERIFIED: native Rust BLS12-381 PLONK verify accepted the proof (for the public inputs \
                 in the file; not compared with an expected statement)"
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("REJECTED: {e:?}");
            ExitCode::FAILURE
        }
    }
}
