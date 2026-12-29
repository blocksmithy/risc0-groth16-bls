# risc0-groth16-bls

A gnark (Go) circuit that verifies a RISC Zero succinct STARK receipt inside a Groth16 proof over
**BLS12-381**, so a RISC Zero proof can be settled on any chain with native BLS12-381 pairing
operations, with a single small pairing check, without touching BN254.

The same circuit can also be proven with **PLONK** (`--format plonk`). Its keys need no ceremony: the
verifying key follows from the circuit and the public Filecoin KZG parameters, and this repository pins
it. See [docs/PLONK.md](docs/PLONK.md).

> **Not audited.** This is a faithful in-circuit reimplementation of RISC Zero's STARK verifier
> (`risc0_zkp::verify`), pinned to and differentially checked against the upstream source - but it has
> **not** had a formal security audit. Review and use accordingly.

## Why BLS12-381

RISC Zero's stock `stark2snark` path wraps proofs into a BN254 Groth16 proof. A chain whose on-chain
pairing operations are BLS12-381 but not BN254 cannot check that proof natively, and BN254 offers only
about 100-bit security against the TNFS family. This project replaces the final wrap so the on-chain verifier is a standard BLS12-381
Groth16 check.

The approach mirrors RISC Zero's own design: re-prove the recursion STARK with a hash native to the
wrapping curve's scalar field, then Groth16-verify that STARK. RISC Zero does this for BN254 with
`identity_p254` (Poseidon over the BN254 scalar field); this project adds the BLS analogue,
`identity_bls` (Poseidon over the BLS12-381 scalar field), and a gnark circuit that verifies its seal.
The `poseidon_bls` hash suite and `identity_bls` entrypoint are an additive contribution to a RISC Zero
fork (the prover side); this repository is the in-circuit verifier and the native verifier.

## Architecture

```
RISC Zero host:  prove -> lift -> join -> succinct receipt (poseidon2 / BabyBear)
                                            |
                                            v   identity_bls    (re-prove with poseidon_bls)
                                     identity_bls receipt       (seal hashed with Poseidon over BLS12-381 Fr)
                                            |
                                            v   shrink_wrap_bls
                            groth16bls (Go)  --  proves the in-circuit STARK verifier (gnark, BLS12-381)
                                            |
                                            v
                     proof / public input / verifying key (portable wire format)
                                            |
                                            v
                     an on-chain BLS12-381 verifier or the native Rust verifier
```

Hashing inside the circuit is native BLS-Fr Poseidon. The trace field BabyBear and its degree-4
extension are used for the FRI/DEEP arithmetic only.

## Layout

| Path | Contents |
|---|---|
| `go/stark/` | The in-circuit RISC Zero STARK verifier (gnark, BLS12-381): validity spine, FRI, claim binding, driven by in-circuit Fiat-Shamir. |
| `go/hash/poseidon_bls/` | In-circuit Poseidon over BLS12-381 Fr (`poseidonperm_x5_255_3`), matching the RISC Zero `poseidon_bls` suite. |
| `go/field/babybear/` | Emulated BabyBear and its degree-4 extension, used for FRI/DEEP arithmetic. |
| `go/cmd/groth16bls/` | The gnark prover backend (`setup`, `prove`, `verify`, `emit-ccs`, `circuit-id`); `--format plonk` selects PLONK ([docs/PLONK.md](docs/PLONK.md)). |
| `go/plonkbls/` | PLONK keys from the Filecoin KZG parameters, and the pinned PLONK verifying key. |
| `go/keys/` | Committed verifying keys + the key manifest; proving keys are fetched from the release. |
| `go/serialize/` | Portable wire-format serialization (`*.portable.bin`) of proof / public input / verifying key. |
| `rust/groth16-bls-verify/` | Standalone `no_std` native BLS12-381 Groth16 verifier for the portable-format proof. |
| `rust/plonk-bls-verify/` | The same for PLONK proofs. |
| `prototype/poseidon_bls/` | Provenance for the Poseidon constants: generator scripts and reference vectors. |
| `testdata/` | The real `identity_bls` seal and claim used as the cross-language known-answer corpus. |

## Two verifiers, one seal

- **In-circuit (gnark):** `go/stark` is a full RISC Zero succinct-receipt verifier expressed as a
  BLS12-381 constraint system; `groth16bls` proves it. This is what makes a STARK cheap to check
  on-chain.
- **Native (Rust):** `rust/groth16-bls-verify` verifies the resulting Groth16 proof in the portable wire
  format - the same check an on-chain verifier performs, runnable off-chain. Call `verify_receipt` with
  your pinned key and `Statement::risc0_v3_2_0_ok(image_id, journal)`, which fills in the risc0 v3.2.0
  control root and control ID and computes the claim digest of a successful run. The library function
  `verify_portable` checks the proof against the public inputs it is given, not what they say. The
  `verify_portable` command takes the claim digest it expects as its fourth argument.
  `rust/plonk-bls-verify` does the same for PLONK proofs, with the same entry points and the pinned
  key's SHA-256 as `PINNED_VK_SHA256`.
- **Go:** `groth16bls verify --claim-digest HEX --proof FILE` checks a proof against the same statement
  and prints it with the SHA-256 of the verifying key used. The key is `--vk FILE` or the active
  key-set; with `--format plonk` it defaults to the pinned PLONK key.

## Keys

The verifying key is committed (`go/keys/<key-set>/vk.bin`, 976 bytes), so **verification needs nothing
extra** - an on-chain verifier and the native Rust verifier already have everything. `prove` also writes
`vk.portable.bin` next to the proof, the key that made it; a relying party verifies against the key it
has pinned, not against that copy.

For **proving**, `groth16bls` ships with a key manifest and fetches the large proving key on first use:

```sh
groth16bls prove --seal seal.bin --out .
```

**There is no active key-set at the moment** (see below), so this command refuses to run until a new
one is added. With an active key-set it needs no flags, no env var and no dev key: it resolves the active key-set from `go/keys/manifest.json`, uses the
embedded vk, and downloads the proving key + constraint system from the ceremony release (each
SHA-256-verified against the manifest, then cached in `~/.risc0/groth16-bls/`). `--key NAME` selects a
different key-set; `--keys DIR` uses a custom keys directory.

**`small-ceremony-2026-12` is revoked** (2026-12-16): its circuit embeds the risc0 v3.1.0 recursion
tables, which accept receipts for false statements ([GHSA-2hwm-f3w3-mqh4](https://github.com/risc0/risc0/security/advisories/GHSA-2hwm-f3w3-mqh4),
fixed in risc0 v3.2.0). A proof that verifies under this key is not evidence that the claimed program
ran. Do not deploy a verifier with it, and stop relying on any that is deployed.

The circuit now embeds the risc0 v3.2.0 recursion tables: 3,228,905 R1CS constraints (domain 2²²),
`ccs_sha256` `25c0cbfac0b766d9f55f9d966a9e5a8f8e6cb783c14943830ad81498771c8020`, built against the
BLS fork's v3.2.0 branch (control root `361e9e5b…`, control ID `b182a24d…`, see
[PUBLIC_INPUTS.md](PUBLIC_INPUTS.md)). It has no ceremony key yet; a new ceremony will produce one.

For the record, it came from a 10-participant Phase-2 MPC ceremony for the
risc0 3.1.0 / gnark v0.16.5 circuit (`ccs_sha256`
`714955459003ba3ecdfad4b11136b78f1ff66ba9402501eec64c0fec5689f9e9`), finalized 2026-12-11 and sealed
with a Cardano mainnet block-hash beacon
([release](https://github.com/blocksmithy/risc0-groth16-bls/releases/tag/keys-small-ceremony-2026-12)).
Its verifying key is `go/keys/small-ceremony-2026-12/vk.bin` (ceremony fingerprint
`26abd9db3def0d8a724bf5b67bf432ba0d5071dfa664cba9db3fea3399e31a72`); verifiers outside gnark use
`vk.portable.bin` next to it, whose SHA-256
`075543f43bec37e983d6e8c7612895675654a2e10ef661fe6046956811d7e412` is the gate value the prover pins.

The key-set before it, **`small-ceremony-2026-06`** (a 10-participant Phase-2 MPC ceremony sealed with a
Cardano mainnet block-hash beacon,
[release](https://github.com/blocksmithy/risc0-groth16-bls/releases/tag/keys-small-ceremony-2026-06)),
is **revoked** (2026-11-30): its circuit was compiled with gnark v0.15.0, whose emulated small-field
arithmetic is unsound (gnark GHSA-3mvx-pp85-pm65), and it embeds the risc0 v3.0.5 recursion tables
(risc0 GHSA-g6qg-9j8p-7j87). Both stay in the manifest as auditable records; `Resolve` refuses them.
For development, use `groth16bls setup --dev --keys DIR` and `prove --dev --keys DIR`.

**PLONK keys** are not in the manifest. Everyone makes them with `groth16bls setup --format plonk` from the
Filecoin phase-1 parameters and arrives at the same verifying key; the pinned one is
`go/plonkbls/vk.portable.bin` (SHA-256
`818286534486c58b9b47e1b3e013c8b912d5fbba26bd7ecc95bea4689ce37f1d`). Without `--dev`,
`prove --format plonk` refuses any other key, so PLONK proofs do not wait for a ceremony. Details in [docs/PLONK.md](docs/PLONK.md).

## Build and test

```sh
make build            # Go circuit + Rust verifier
make test             # all tests
make test-negative    # the single-mutation rejection suite
make kat              # cross-language known-answer tests
make verify-constants # re-extract every pinned constant from its upstream source
make pipeline-e2e     # real seal -> Groth16 (dev key) -> Go + Rust verify
make pipeline-e2e-plonk COMMONS=commons.bin  # real seal -> PLONK (pinned key) -> Go + Rust verify
```

## Security model

The repository follows a soundness-first engineering discipline: no cryptographic constants from
memory, every hint output constrained, mandatory single-mutation negative tests, and byte-exact
fidelity to the pinned RISC Zero verifier. The receipt is fully adversarial input; the circuit is the
security boundary.

The Groth16 keys come from a Phase-2 MPC ceremony (see Keys); `prove` fails closed unless the loaded
key matches the pinned ceremony fingerprint, so it cannot silently fall back to an insecure dev key.
Both recorded key-sets are revoked, so `prove` needs `--dev` (insecure, development only) until a new
ceremony has been held.

PLONK replaces the ceremony with the assumption that nobody knows τ behind the Filecoin phase-1
parameters - the same assumption phase 1 of the Groth16 ceremonies already makes. `setup` checks the
parameter file against the pinned `[τ]₂` and checks every point; without `--dev`, `prove` fails closed on
any verifying key other than the pinned one.

### Soundness level

The circuit checks the `identity_bls` receipt with RISC Zero's FRI parameters: 50 queries, rate 1/4, the
degree-4 extension of BabyBear, no proof-of-work grinding. The soundness level is that of these parameters:

- about 100 bits under the Reed-Solomon proximity conjecture RISC Zero uses for its published 99 bits;
- about 47 bits proven, from the list-decoding analysis up to the Johnson bound;
- about 96 bits for the whole chain from rv32im segments (po2 22) to this receipt, under the same conjecture.

None of these models reaches 128 bits. The outer proof adds the assumptions of its backend: the ceremony for
Groth16, and for PLONK the hardness of the discrete logarithm behind the Filecoin powers of τ (about 114 bits
against Cheon's attack).

## Documents

| Document | Purpose |
|---|---|
| [END_TO_END.md](END_TO_END.md) | Prove and verify a RISC Zero guest end to end - the hello-world walkthrough. |
| [go/STARK_VERIFY_SPEC.md](go/STARK_VERIFY_SPEC.md) | The RISC0 STARK verifier specification the circuit implements. |
| [PUBLIC_INPUTS.md](PUBLIC_INPUTS.md) | Public-input layout. |
| [docs/PLONK.md](docs/PLONK.md) | The PLONK backend: keys without a ceremony, the pinned key, the portable PLONK format. |

Status: research-grade. Code-reviewed, not externally audited.
