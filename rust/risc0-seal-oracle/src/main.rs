//! RISC0 oracle of the differential harness (DIFFERENTIAL_HARNESS.md).
//!
//! Usage: `risc0-seal-oracle CORPUS_DIR OUT.json`
//!
//! For every seal in the corpus manifest, builds the `SuccinctReceipt` that `identity_bls` would
//! return for it (hashfn `poseidon_bls`, control id `BLS_IDENTITY_CONTROL_ID` in its one-leaf
//! depth-8 control group, claim = the manifest's claim digest) and runs the pinned fork's own
//! `SuccinctReceipt::verify_integrity_with_context`. Nothing of the verifier is reimplemented here.
//! A panic inside the verifier counts as a rejection (stage `panic`).

use std::{collections::BTreeMap, fs, panic, path::Path, process::ExitCode};

use risc0_circuit_recursion::control_id::{ALLOWED_CONTROL_ROOT, BLS_IDENTITY_CONTROL_ID};
use risc0_zkp::core::{digest::Digest, hash::hash_suite_from_name};
use risc0_zkvm::{
    sha::{Digestible, Impl, Sha256},
    MaybePruned, ReceiptClaim, SuccinctReceipt, SuccinctReceiptVerifierParameters, VerifierContext,
};
use serde_json::{json, Value};

const VERSION: u64 = 1;
const HASHFN: &str = "poseidon_bls";
/// MerkleGroup depth of every recursion control group (risc0 zkvm receipt/merkle.rs).
const CONTROL_GROUP_DEPTH: usize = 8;

type Res<T> = Result<T, String>;

fn digest_from_hex(h: &str) -> Res<Digest> {
    if h.len() != 64 {
        return Err(format!("digest {h:?} is not 64 hex characters"));
    }
    let mut b = [0u8; 32];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).map_err(|e| format!("{h:?}: {e}"))?;
    }
    Ok(Digest::from(b))
}

fn str_field<'a>(v: &'a Value, key: &str) -> Res<&'a str> {
    v.get(key).and_then(Value::as_str).ok_or_else(|| format!("manifest: missing string {key:?}"))
}

fn run(corpus: &Path, out: &Path) -> Res<usize> {
    let manifest: Value = serde_json::from_slice(
        &fs::read(corpus.join("manifest.json")).map_err(|e| format!("read manifest: {e}"))?,
    )
    .map_err(|e| format!("parse manifest: {e}"))?;
    if manifest.get("version").and_then(Value::as_u64) != Some(VERSION) {
        return Err(format!("manifest version is not {VERSION}"));
    }

    // The statement: the manifest's control root and control id must be the fork's constants.
    let claim_digest = digest_from_hex(str_field(&manifest, "claim_digest")?)?;
    if digest_from_hex(str_field(&manifest, "control_root")?)? != ALLOWED_CONTROL_ROOT {
        return Err(format!("manifest control_root differs from the fork's ALLOWED_CONTROL_ROOT {ALLOWED_CONTROL_ROOT}"));
    }
    if digest_from_hex(str_field(&manifest, "control_id")?)? != BLS_IDENTITY_CONTROL_ID {
        return Err(format!("manifest control_id differs from the fork's BLS_IDENTITY_CONTROL_ID {BLS_IDENTITY_CONTROL_ID}"));
    }

    let suite = hash_suite_from_name(HASHFN).ok_or("poseidon_bls hash suite not compiled in")?;

    // identity_bls: ProverOpts::with_control_ids(vec![BLS_IDENTITY_CONTROL_ID]) -> a MerkleGroup of
    // depth 8 whose other leaves are zero. The inclusion proof of leaf 0 is the roots of the
    // all-zero subtrees of size 2^i (MerkleGroup::get_proof_by_index).
    let mut siblings = Vec::with_capacity(CONTROL_GROUP_DEPTH);
    let mut zero_root = Digest::ZERO;
    for _ in 0..CONTROL_GROUP_DEPTH {
        siblings.push(zero_root);
        zero_root = *suite.hashfn.hash_pair(&zero_root, &zero_root);
    }
    let to_value = |d: &Digest| serde_json::to_value(d).map_err(|e| e.to_string());
    let template = json!({
        "seal": [],
        "control_id": to_value(&BLS_IDENTITY_CONTROL_ID)?,
        "claim": serde_json::to_value(MaybePruned::<ReceiptClaim>::Pruned(claim_digest))
            .map_err(|e| e.to_string())?,
        "hashfn": HASHFN,
        "verifier_parameters": to_value(&Digest::ZERO)?,
        "control_inclusion_proof": {
            "index": 0,
            "digests": siblings.iter().map(to_value).collect::<Res<Vec<_>>>()?,
        },
    });
    let mut receipt: SuccinctReceipt<ReceiptClaim> =
        serde_json::from_value(template).map_err(|e| format!("build receipt: {e}"))?;

    // identity_bls's verifier parameters: control_root = the control group's root, inner control
    // root = ALLOWED_CONTROL_ROOT (the root the seal's output must carry).
    let mut params = SuccinctReceiptVerifierParameters::default();
    params.control_root = receipt
        .control_inclusion_proof
        .root(&BLS_IDENTITY_CONTROL_ID, suite.hashfn.as_ref());
    params.inner_control_root = Some(ALLOWED_CONTROL_ROOT);
    receipt.verifier_parameters = params.digest();
    let ctx = VerifierContext::empty()
        .with_suites(BTreeMap::from([(HASHFN.to_string(), suite)]))
        .with_succinct_verifier_parameters(params.clone());

    let cases = manifest["cases"].as_array().ok_or("manifest: no cases")?;
    let mut verdicts = Vec::with_capacity(cases.len());
    for case in cases {
        let id = str_field(case, "id")?;
        let bytes = fs::read(corpus.join(str_field(case, "file")?)).map_err(|e| format!("{id}: {e}"))?;
        let sha = Impl::hash_bytes(&bytes).to_string();
        let (accept, stage, reason) = if bytes.len() % 4 != 0 {
            (false, "read", format!("{} bytes, not a multiple of 4", bytes.len()))
        } else {
            receipt.seal = bytes.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
            let r = &receipt;
            match panic::catch_unwind(panic::AssertUnwindSafe(|| r.verify_integrity_with_context(&ctx))) {
                Ok(Ok(())) => (true, "", String::new()),
                Ok(Err(e)) => (false, "verify", e.to_string()),
                Err(p) => {
                    let msg = p
                        .downcast_ref::<&str>()
                        .map(|s| s.to_string())
                        .or_else(|| p.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "panic".into());
                    (false, "panic", msg)
                }
            }
        };
        println!("{:<46} {}", id, if accept { "accept".to_string() } else { format!("reject@{stage}") });
        let mut v = json!({"id": id, "sha256": sha, "accept": accept});
        if !accept {
            v["stage"] = json!(stage);
            v["reason"] = json!(reason);
        }
        verdicts.push(v);
    }

    let mut provenance = json!({
        "verifier": "risc0_zkvm::SuccinctReceipt::verify_integrity_with_context",
        "control_group_root": params.control_root.to_string(),
        "allowed_control_root": ALLOWED_CONTROL_ROOT.to_string(),
        "bls_identity_control_id": BLS_IDENTITY_CONTROL_ID.to_string(),
    });
    if let Ok(head) = std::env::var("RISC0_CLONE_HEAD") {
        provenance["risc0_clone_head"] = json!(head);
    }
    let n = verdicts.len();
    let doc = json!({
        "version": VERSION,
        "oracle": "risc0: pinned fork, SuccinctReceipt::verify_integrity_with_context",
        "provenance": provenance,
        "verdicts": verdicts,
    });
    let mut bytes = serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    fs::write(out, bytes).map_err(|e| format!("write {}: {e}", out.display()))?;
    Ok(n)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: risc0-seal-oracle CORPUS_DIR OUT.json");
        return ExitCode::from(2);
    }
    // Keep verifier panics (caught above) out of the output.
    panic::set_hook(Box::new(|_| {}));
    match run(Path::new(&args[1]), Path::new(&args[2])) {
        Ok(n) => {
            eprintln!("risc0-seal-oracle: {n} verdicts written to {}", args[2]);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("risc0-seal-oracle: {e}");
            ExitCode::FAILURE
        }
    }
}
