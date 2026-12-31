# End to end: a RISC Zero program to a verified BLS12-381 proof

This walks a real RISC Zero v3.2.0 guest, the stock `hello-world` example, from execution to a
BLS12-381 PLONK proof under the pinned production key, and verifies the proof with this repo's Go
prover and its native Rust verifier. Proof, verifying key and public inputs are in the portable format
of [docs/PLONK.md](docs/PLONK.md), so the same bytes also verify on-chain with a chain's BLS12-381
pairing operations.

```
guest execution            (RISC Zero)
  -> succinct receipt      lift + join                  (RISC Zero)
  -> identity_bls receipt  re-prove with poseidon_bls   (fork: blocksmithy/risc0)
  -> PLONK proof           groth16bls --format plonk     proves the in-circuit STARK verifier
  -> verify                groth16bls verify / native Rust / on-chain
```

Groth16 proves the same circuit with a key from a trusted-setup ceremony. The risc0 v3.2.0 circuit has
no ceremony key yet (see the [README](README.md)), so the Groth16 commands run with `--dev` keys, which
are insecure and meant for local tests. The PLONK key needs no ceremony: it is computed from public
parameters, and every build of `groth16bls` pins it.

## Prerequisites

**1. Build the prover (this repo).**

```sh
make groth16bls            # builds go/groth16bls
```

**2. Make the PLONK keys, once.** `setup` reads the Filecoin powers of tau (phase 1 of the Filecoin
ceremony, `challenge_19`) from a sealed phase-1 file, `commons.bin`. The `ingest-ptau` tool of
[blocksmithy/gnark-mpc-ceremony](https://github.com/blocksmithy/gnark-mpc-ceremony) reads the parts it
needs from the Filecoin download server and writes that file:

```sh
go install github.com/blocksmithy/gnark-mpc-ceremony/cmd/ingest-ptau@882a74708ccfbd82fd1b260eed93cbfdf41cbabc
ingest-ptau --power 23 --out commons.bin
sha256sum commons.bin      # 19ad059f0bc70ef0b9d9861bb6fd5d9a1491d8bf6ac285b4d5764ecdb12c169a
go/groth16bls setup --format plonk --commons commons.bin
```

`setup` checks the file as [docs/PLONK.md](docs/PLONK.md) describes, writes the keys to
`~/.risc0/plonk-bls/` and fails if the verifying key it computes is not the pinned one
(`vk.portable.bin` sha256 `818286534486c58b9b47e1b3e013c8b912d5fbba26bd7ecc95bea4689ce37f1d`).
`commons.bin` is 2.4 GB; `setup` takes about half an hour and 10 GB of memory.

**3. Clone the RISC Zero fork** (RISC Zero v3.2.0 plus `poseidon_bls` and `identity_bls`):

```sh
git clone --depth 1 -b v3.2.0-bls.1 https://github.com/blocksmithy/risc0
```

The fork is a large repository and uses Git LFS; `--depth 1` keeps the checkout small.

## Prove the hello-world example

The fork ships `examples/hello-world`: a guest that proves it knows the factors of 391 without
revealing them. One edit makes it write the `identity_bls` seal that `groth16bls` proves.

### 1. Write the identity_bls seal

In `examples/hello-world/src/main.rs`, after the `receipt.verify(...)` call, compress the receipt,
re-prove it with `identity_bls`, write the seal, and print the claim digest the proof will be checked
against:

```rust
use risc0_zkvm::{get_prover_server, sha::Digestible, ProverOpts, ReceiptClaim};

// ...after receipt.verify(MULTIPLY_ID):
let opts = ProverOpts::succinct();
let prover = get_prover_server(&opts).unwrap();
let succinct = prover.compress(&opts, &receipt).unwrap();
let bls = prover
    .identity_bls(succinct.inner.succinct().unwrap())
    .unwrap();
std::fs::write("seal.bin", bls.get_seal_bytes()).unwrap();

let claim = ReceiptClaim::ok(MULTIPLY_ID, receipt.journal.bytes.clone());
println!("claim digest {}", claim.digest());
```

The claim digest is computed from the image ID and the journal, as a verifier would compute it, not
taken from the receipt.

### 2. Run it

```sh
cd examples/hello-world
cargo run --release --features prove
```

Expected output:

```
I know the factors of 391, and I can prove it!
claim digest <64 hex digits>
```

### 3. Prove with PLONK

```sh
go/groth16bls prove --format plonk --seal seal.bin --out out
```

`prove` refuses any key other than the pinned one before it starts. It takes about two minutes and
16 GB of memory, and writes `proof.portable.bin`, `public.portable.bin` and `vk.portable.bin` to `out/`.

### 4. Verify

With the Go prover, against the statement and the pinned key:

```sh
go/groth16bls verify --format plonk --claim-digest CLAIM_DIGEST_HEX \
  --proof out/proof.portable.bin --public out/public.portable.bin
```

With the native Rust verifier, independent of gnark:

```sh
cargo run --release --manifest-path rust/plonk-bls-verify/Cargo.toml --bin verify_portable -- \
  out/vk.portable.bin out/proof.portable.bin out/public.portable.bin CLAIM_DIGEST_HEX
```

Both add the risc0 v3.2.0 control root and control ID to the claim digest, derive the five public
inputs from them, and check the proof against those inputs. `verify_portable` refuses a verifying key
other than the pinned one unless `--any-key` is given.

## Verifying the proof elsewhere

A verifier states what it expects the proof to prove: the claim digest of the receipt, computed from
the image ID and the journal, together with the risc0 v3.2.0 control root and control ID. A proof
checked against a file of public inputs that came with it shows that some statement holds, not which
one.

- **On-chain.** A smart contract checks the proof with the chain's BLS12-381 pairing operations. The
  byte layouts are in [docs/PLONK.md](docs/PLONK.md) and the public inputs in
  [PUBLIC_INPUTS.md](PUBLIC_INPUTS.md). The contract fixes public inputs 0, 1 and 4 to the v3.2.0
  constants and computes inputs 2 and 3 from `ReceiptClaim::ok(image_id, journal).digest()`.
- **Rust library.** `verify_receipt(vk, proof, &Statement::risc0_v3_2_0_ok(image_id, journal))` from
  `rust/plonk-bls-verify`. `vk` is the verifying key the relying party has pinned, not the copy that
  came with the proof.

## Groth16 with a dev key

For local tests of the Groth16 path, `--dev` makes an insecure key on the spot and proves with it:

```sh
go/groth16bls setup --dev
go/groth16bls prove --dev --seal seal.bin --out out-groth16
cargo run --release --manifest-path rust/groth16-bls-verify/Cargo.toml --bin verify_portable -- \
  out-groth16/vk.portable.bin out-groth16/proof.portable.bin out-groth16/public.portable.bin CLAIM_DIGEST_HEX
```

Whoever ran the dev setup can forge proofs under its key. The fork's one-call path,
`ProverOpts::groth16_bls()`, runs the same Groth16 prover and refuses to run until a ceremony key is
active.

## Notes

- There is no active Groth16 key-set. `small-ceremony-2026-12` is revoked (risc0 GHSA-2hwm-f3w3-mqh4),
  and so is `small-ceremony-2026-06` (gnark GHSA-3mvx-pp85-pm65; risc0 GHSA-g6qg-9j8p-7j87). Do not use
  the fork tags that embed them: `v3.1.0-bls.3` and `v3.0.5-bls.1`. The code is not yet externally
  audited.
- For GPU proving, build `groth16bls-gpu` (`make groth16bls-gpu`, ICICLE/CUDA).
