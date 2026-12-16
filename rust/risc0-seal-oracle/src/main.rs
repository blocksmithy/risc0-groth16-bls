//! RISC0 oracle of the differential harness (DIFFERENTIAL_HARNESS.md).
//!
//! Usage: `risc0-seal-oracle CORPUS_DIR OUT.json`
//!
//! For every seal in the corpus manifest, builds the `SuccinctReceipt` that `identity_bls` would
//! return for it under the case's statement (hashfn `poseidon_bls`, the control id in its one-leaf
//! depth-8 control group, claim = the statement's claim digest, inner control root = the
//! statement's control root) and runs the pinned fork's own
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

/// Manifest/verdict format version (go/diffharness ManifestVersion).
const VERSION: u64 = 2;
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

/// What a relying party checks the seal against.
#[derive(Clone, Copy)]
struct Statement {
    claim_digest: Digest,
    control_root: Digest,
    control_id: Digest,
}

fn statement_of(v: &Value) -> Res<Statement> {
    Ok(Statement {
        claim_digest: digest_from_hex(str_field(v, "claim_digest")?)?,
        control_root: digest_from_hex(str_field(v, "control_root")?)?,
        control_id: digest_from_hex(str_field(v, "control_id")?)?,
    })
}

/// The receipt identity_bls returns for a seal proving `st` (seal left empty), the verifier context
/// of a relying party that expects `st`, and the control-group root in its verifier parameters.
///
/// identity_bls proves with ProverOpts::with_control_ids(vec![control_id]): a MerkleGroup of depth 8
/// whose other leaves are zero. The inclusion proof of leaf 0 is the roots of the all-zero subtrees of
/// size 2^i (MerkleGroup::get_proof_by_index); its verifier parameters carry that group's root as
/// control_root and the expected inner control root.
fn receipt_for(st: &Statement) -> Res<(SuccinctReceipt<ReceiptClaim>, VerifierContext, Digest)> {
    let suite = hash_suite_from_name(HASHFN).ok_or("poseidon_bls hash suite not compiled in")?;
    let mut siblings = Vec::with_capacity(CONTROL_GROUP_DEPTH);
    let mut zero_root = Digest::ZERO;
    for _ in 0..CONTROL_GROUP_DEPTH {
        siblings.push(zero_root);
        zero_root = *suite.hashfn.hash_pair(&zero_root, &zero_root);
    }
    let to_value = |d: &Digest| serde_json::to_value(d).map_err(|e| e.to_string());
    let template = json!({
        "seal": [],
        "control_id": to_value(&st.control_id)?,
        "claim": serde_json::to_value(MaybePruned::<ReceiptClaim>::Pruned(st.claim_digest))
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

    let mut params = SuccinctReceiptVerifierParameters::default();
    params.control_root = receipt.control_inclusion_proof.root(&st.control_id, suite.hashfn.as_ref());
    params.inner_control_root = Some(st.control_root);
    receipt.verifier_parameters = params.digest();
    let group_root = params.control_root;
    let ctx = VerifierContext::empty()
        .with_suites(BTreeMap::from([(HASHFN.to_string(), suite)]))
        .with_succinct_verifier_parameters(params);
    Ok((receipt, ctx, group_root))
}

fn run(corpus: &Path, out: &Path) -> Res<usize> {
    let manifest: Value = serde_json::from_slice(
        &fs::read(corpus.join("manifest.json")).map_err(|e| format!("read manifest: {e}"))?,
    )
    .map_err(|e| format!("parse manifest: {e}"))?;
    if manifest.get("version").and_then(Value::as_u64) != Some(VERSION) {
        return Err(format!("manifest version is not {VERSION}"));
    }

    // The default statement must be the fork's own constants; per-case statements differ on purpose.
    let default_st = statement_of(&manifest)?;
    if default_st.control_root != ALLOWED_CONTROL_ROOT {
        return Err(format!("manifest control_root differs from the fork's ALLOWED_CONTROL_ROOT {ALLOWED_CONTROL_ROOT}"));
    }
    if default_st.control_id != BLS_IDENTITY_CONTROL_ID {
        return Err(format!("manifest control_id differs from the fork's BLS_IDENTITY_CONTROL_ID {BLS_IDENTITY_CONTROL_ID}"));
    }
    let (_, _, default_group_root) = receipt_for(&default_st)?;

    let cases = manifest["cases"].as_array().ok_or("manifest: no cases")?;
    let mut verdicts = Vec::with_capacity(cases.len());
    for case in cases {
        let id = str_field(case, "id")?;
        let st = match case.get("statement") {
            Some(s) if !s.is_null() => statement_of(s).map_err(|e| format!("{id}: {e}"))?,
            _ => default_st,
        };
        let bytes = fs::read(corpus.join(str_field(case, "file")?)).map_err(|e| format!("{id}: {e}"))?;
        let sha = Impl::hash_bytes(&bytes).to_string();
        let (accept, stage, reason) = if bytes.len() % 4 != 0 {
            (false, "read", format!("{} bytes, not a multiple of 4", bytes.len()))
        } else {
            let seal: Vec<u32> =
                bytes.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
            // The receipt and context are built inside the unwind boundary too: the control-group
            // root of a control id that is not a valid poseidon_bls digest (>= r) panics in
            // hash_pair, exactly as it would for a relying party configuring that statement.
            let verify = || -> Res<Result<(), String>> {
                let (mut receipt, ctx, _) = receipt_for(&st)?;
                receipt.seal = seal;
                Ok(receipt.verify_integrity_with_context(&ctx).map_err(|e| e.to_string()))
            };
            match panic::catch_unwind(panic::AssertUnwindSafe(verify)) {
                Ok(Ok(Ok(()))) => (true, "", String::new()),
                Ok(Ok(Err(e))) => (false, "verify", e),
                Ok(Err(e)) => return Err(format!("{id}: {e}")),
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
        "control_group_root": default_group_root.to_string(),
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
