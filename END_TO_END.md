# End to end: a RISC Zero program to a verified BLS12-381 Groth16 proof

> [!CAUTION]
> This guide uses RISC Zero v3.1.0 and the `small-ceremony-2026-12` key. Both are unsafe: a prover can
> produce receipts for false statements ([GHSA-2hwm-f3w3-mqh4](https://github.com/risc0/risc0/security/advisories/GHSA-2hwm-f3w3-mqh4)).
> The key-set is revoked and `groth16bls prove` refuses it, so the steps below no longer run as written.
> The guide will be updated for RISC Zero v3.2.0 and a new key.

This walks a real RISC Zero guest - the stock `hello-world` example - from execution all the way to a
BLS12-381 Groth16 proof that verifies, in a single prover call. The proof is in the portable wire
format, so the same bytes verify on-chain (with a chain's BLS12-381 pairing operations) and off-chain
(this repo's native Rust verifier).

```
guest execution            (RISC Zero)
  -> succinct receipt      lift + join                 (RISC Zero)
  -> identity_bls receipt  re-prove with poseidon_bls  (fork: blocksmithy/risc0)
  -> BLS Groth16 receipt   groth16bls (this repo)      proves the in-circuit STARK verifier
  -> verify                fork verifier / native Rust / on-chain
```

`ProverOpts::groth16_bls()` drives the whole chain in one call: the fork re-proves the succinct receipt
with `identity_bls`, then spawns the `groth16bls` prover, and returns a `Groth16Bls` receipt.

## Prerequisites

**1. Build the `groth16bls` prover (this repo).** The fork's `shrink_wrap_bls` finds it on `$PATH`, or
you can point at it with `RISC0_GROTH16_BLS_BIN`.

```sh
make groth16bls            # builds go/groth16bls
# or: make install-groth16bls   # installs it onto $PATH
```

No key handling is needed: on the first non-dev prove, `groth16bls` resolves the active key-set from
its manifest, downloads the proving key from the ceremony release (SHA-256-verified), and caches it
under `~/.risc0/groth16-bls/`. The verifying key is already embedded.

**2. Clone the RISC Zero fork** (RISC Zero v3.1.0 plus `poseidon_bls`, `identity_bls`,
`ReceiptKind::Groth16Bls`, and the `small-ceremony-2026-12` verifying key):

```sh
git clone --depth 1 -b v3.1.0-bls.3 https://github.com/blocksmithy/risc0
```

The fork is a large repository and uses Git LFS; `--depth 1` keeps the checkout to roughly 320 MB.

**3. Drop the `smartcore-ml` example from the examples workspace.** Its git dependency
`https://github.com/risc0/smartcore.git` no longer exists upstream, so Cargo cannot load the
`examples/` workspace while that member is listed. Delete the line `"smartcore-ml",` from the
`members` list in `examples/Cargo.toml`; `hello-world` does not depend on it.

## Prove and verify the hello-world example

The fork ships `examples/hello-world`: a guest that proves it knows the factors of 391 without
revealing them. Three small edits turn its receipt into a BLS12-381 Groth16 receipt and verify it.

### 1. Enable the fork's `bls` feature

In `examples/hello-world/Cargo.toml`, turn on `bls` for `risc0-zkvm`:

```toml
risc0-zkvm = { path = "../../risc0/zkvm", features = ["bls"] }
```

The BLS12-381 verifier and the embedded ceremony key are behind this feature. Without it the
`small_ceremony_2026_12()` call below does not compile, and a `Groth16Bls` receipt fails verification.

### 2. Prove to a BLS Groth16 receipt

In `examples/hello-world/src/lib.rs`, replace the `prove` call so it proves with `groth16_bls` (drop the now-unused `let prover`):

```rust
use risc0_zkvm::{default_prover, ExecutorEnv, InnerReceipt, ProverOpts, Receipt};

// ...inside multiply():
let receipt = default_prover()
    .prove_with_opts(env, MULTIPLY_ELF, &ProverOpts::groth16_bls())
    .unwrap()
    .receipt;

if let InnerReceipt::Groth16Bls(ref g) = receipt.inner {
    println!("produced a BLS12-381 Groth16 receipt ({}-byte seal)", g.seal.len());
}
```

### 3. Verify against the ceremony key

In `examples/hello-world/src/main.rs`, replace the `receipt.verify(...)` call to install the production
verifying key and verify. The BLS verifier has no default key (it is ceremony-specific), so the relying
party installs it explicitly - here, the `small-ceremony-2026-12` key baked into the fork. Those are the
same bytes as [go/keys/small-ceremony-2026-12/vk.portable.bin](go/keys/small-ceremony-2026-12/vk.portable.bin)
(SHA-256 `075543f43bec37e983d6e8c7612895675654a2e10ef661fe6046956811d7e412`):

```rust
use risc0_zkvm::{Groth16BlsReceiptVerifierParameters, VerifierContext};

// ...after obtaining `receipt`:
let ctx = VerifierContext::default().with_groth16_bls_verifier_parameters(
    Groth16BlsReceiptVerifierParameters::small_ceremony_2026_12(),
);
receipt
    .verify_with_context(&ctx, MULTIPLY_ID)
    .expect("BLS Groth16 receipt failed to verify");
println!("verified the BLS12-381 Groth16 receipt against the small-ceremony-2026-12 key");
```

A relying party that gets the key from elsewhere passes its bytes to
`Groth16BlsReceiptVerifierParameters::with_verifying_key(...)` instead.

### 4. Run it

```sh
cd examples/hello-world
RISC0_GROTH16_BLS_BIN=/path/to/go/groth16bls \
  cargo run --release --features prove
```

On the first run the prover pauses with no progress output while it downloads about 2.5 GB (the
proving key and constraint system) into `~/.risc0/groth16-bls/`. This is the key fetch, not a hang. At
the roughly 1.2 MB/s the release CDN delivered on 2026-12-12 it takes about half an hour; the download
only aborts if no data arrives for two minutes. Expected output:

```
produced a BLS12-381 Groth16 receipt (388-byte seal)
I know the factors of 391, and I can prove it!
verified the BLS12-381 Groth16 receipt against the small-ceremony-2026-12 key
```

Measured on 2026-12-13 on a 16-thread laptop CPU, with the keys already cached: the first release build
of the fork took about 36 minutes and the run itself about 12 minutes, CPU only. Peak memory of a
single process was about 10 GB.

That is the full pipeline: a guest program proven to a BLS12-381 Groth16 receipt and verified, with no
manual steps between `prove` and a checkable proof.

## Verifying the proof elsewhere

The receipt's seal is the portable-v2 proof; the same bytes verify two other ways. Either way the
verifier states what it expects the proof to prove: the claim digest of the receipt, computed from the
image ID and the journal, together with the risc0 v3.2.0 control root and control ID. A proof checked
against a file of public inputs that came with it shows that some statement holds, not which one.

- **On-chain.** A smart contract checks the proof with the chain's BLS12-381 pairing operations.
  The proof and verifying key are the `proof.portable.bin` / `vk.portable.bin` byte layout described
  in [PUBLIC_INPUTS.md](PUBLIC_INPUTS.md). The contract fixes public inputs 0, 1 and 4 to the v3.2.0
  constants and computes inputs 2 and 3 from `ReceiptClaim::ok(image_id, journal).digest()`.
- **Native Rust, standalone.** In a program, call
  `verify_receipt(vk, proof, &Statement::risc0_v3_2_0_ok(image_id, journal))` from
  `rust/groth16-bls-verify`. From the command line, run the `groth16bls` prover directly on an
  `identity_bls` seal to emit the portable files, then check them against the claim digest:

  ```sh
  groth16bls prove --seal seal.bin --out .
  cargo run -p groth16-bls-verify --bin verify_portable --release -- \
    vk.portable.bin proof.portable.bin public.portable.bin CLAIM_DIGEST_HEX
  ```

  `vk.portable.bin` in the prover's output is the key that made the proof. A relying party uses
  the verifying key it has pinned, not the copy that came with the proof.

## Notes

- There is no active key-set. `small-ceremony-2026-12` is revoked (risc0 GHSA-2hwm-f3w3-mqh4), and so is
  `small-ceremony-2026-06` (gnark GHSA-3mvx-pp85-pm65; risc0 GHSA-g6qg-9j8p-7j87). Do not use the fork
  tags that embed them: `v3.1.0-bls.3` and `v3.0.5-bls.1`. `--dev` selects the
  insecure dev key for local work only. The code is not yet externally audited.
- For GPU proving, build `groth16bls-gpu` (`make groth16bls-gpu`, ICICLE/CUDA) and the fork picks it up
  when compiled with `cuda`.
