# PUBLIC_INPUTS.md - public input layout (authoritative)

This file defines the circuit's public input layout once. Any change is
breaking: version bump, new VK hash recorded, changelog entry.

> Status: **IMPLEMENTED.** Wired by `go/stark/claim.go::BindClaim`, composed into
> `stark/driver.go::VerifyReceipt`. Validated: `TestBindClaimMatchesRisc0Claim` (claim reconstruction ==
> the claim digest RISC0 printed for the seal, non-circular), `TestVerifyReceiptRejectsWrongPublic` (all 5 inputs bound),
> `TestReceiptPublicsMatchPlatform`. Constants checked by `make verify-constants`.

## We match RISC0's Groth16 receipt schema exactly - just over BLS12-381 instead of BN254

**Source of truth: RISC0.** `risc0-groth16` `src/verifier.rs::Verifier::new` builds
the public-input vector `[a0, a1, c0, c1, id_bn254_fr]` via `split_digest`; we reproduce it byte-for-
byte over the BLS12-381 scalar field. control_root, control_id and claim_digest are **public inputs**,
not constants in the circuit: the circuit binds each to the seal, and the verifier of the proof checks
them. The verifier fixes inputs 0, 1 and 4 to the risc0 v3.2.0 constants below and computes inputs 2
and 3 from the claim it expects; a valid proof checked against other inputs does not show which
receipt it is about.

The verifying key is not shared across risc0 versions. The circuit embeds the v3.2.0 recursion tables
(taps and poly_ext), so a risc0 version with other tables needs a new circuit and a new key, with new
values for inputs 0, 1 and 4.

## Layout

| Index | Name | Origin | Varies per proof |
|---|---|---|---|
| 0 | `control_root_low`  | inner poseidon2 recursion control root (split, low) | No (platform constant) |
| 1 | `control_root_high` | inner poseidon2 recursion control root (split, high) | No (platform constant) |
| 2 | `claim_digest_low`  | the `ReceiptClaim` digest (image_id + journal), split low | Yes |
| 3 | `claim_digest_high` | the `ReceiptClaim` digest, split high | Yes |
| 4 | `control_id`        | the recursion program's control_id (= CODE-group root) | No (per program/version) |

Total: **5 public scalars** (BLS12-381 Fr). gnark's emulated-field range checks inject exactly one
bsb22 (Pedersen) commitment, so the proof carries `n_commitments = 1` and the verifying key's `K`
array has **7 entries** (1 one-wire + 5 public + 1 commitment). An on-chain verifier MUST
include the commitment and its proof-of-knowledge terms in the pairing check.

## Encodings (layout `risc0_claim_bls12_381/1`)

The same five scalars, in the same order, for every proof format of a RISC0 receipt over BLS12-381
(Groth16 and PLONK):

- **Binary:** `public.portable.bin`, 168 bytes: `u32 BE n_inner = 5 ‖ u32 BE n_limbs = 1 ‖ 5 × 32-byte
  big-endian scalars`, each `< r`. `groth16bls prove` writes it; the Rust verifier reads it with
  `parse_public`.
- **Text:** each scalar as exactly 64 lowercase hex digits, big-endian, no `0x`.
- **Digests** (`control_root`, `claim_digest`, `control_id`) keep RISC0's own hex, the byte order of
  `Digest::as_bytes()`. A scalar is **not** its digest's hex: `control_id` the scalar is the digest's
  bytes reversed, and each half is 16 of them reversed (see the two sections below). Worked example,
  risc0 v3.2.0:

  | Value | Hex |
  |---|---|
  | `BLS_IDENTITY_CONTROL_ID`, the digest | `b182a24d3d021653422be786870772450d060df2b675058b20e126da17144350` |
  | input 4, `control_id`, the scalar | `50431417da26e1208b0575b6f20d060d4572078786e72b425316023d4da282b1` |
  | `ALLOWED_CONTROL_ROOT`, the digest | `361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775` |
  | input 0, `control_root_low` | `0000000000000000000000000000000046c0c8b451bbe5bc384fc9785b9e1e36` |
  | input 1, `control_root_high` | `0000000000000000000000000000000075d7d04334a357b80b50571a6b2ede4a` |

  Known-answer files: the base seal's `public.portable.bin` has git blob
  `5417f19f647d894cd96cb266fbe369c5733c9bc3` (sha256
  `07b156e82e2aa93a77239cd9d1d3fb351e44400f8242e17ec975b7bdbb6dec0e`); the journal-200 seal's has sha256
  `ea60c456f6db2776b49c44246b144db131d417fcaac8f6419e0d1b944bd84993`.

## Digest split (`control_root`, `claim_digest`) - RISC0 `split_digest`

A RISC0 `Digest` is `[u32; 8]`; `as_bytes()` is its little-endian byte image. `split_digest` reverses
the 32-byte image to big-endian and returns `(low = be[16:32], high = be[0:16])`, each a 128-bit Fr.
For the 8-word digest this is equivalent (and implemented in-circuit) as:

- `low  = words[0] + words[1]·2³² + words[2]·2⁶⁴ + words[3]·2⁹⁶`
- `high = words[4] + words[5]·2³² + words[6]·2⁶⁴ + words[7]·2⁹⁶`

Each half `< 2^128 ≪ r`, so no Fr wraparound. The `control_root` words are the even-indexed entries of
`globals[0:16]`; the `claim_digest` words come from `globals[16:32]` (16 SHA half-words via
`read_sha_halfs`, each range-checked `< 2^16` in-circuit, mirroring RISC0).

## `control_id` (index 4)

Not split. `control_id = from_be_bytes(reverse(digest.as_bytes())) = from_le_bytes(as_bytes)` =
`digest_to_fr` - the CODE-group Merkle root carried as a single Fr. Must be `< r` (it is). The
in-circuit binding is `code_root == control_id` (the circuit does not hardcode the value).

## Expected platform constants (checked by the verifier, not contained in the circuit)

A verifier pins inputs 0, 1 and 4 to these values and computes inputs 2 and 3 from the claim it
expects. `rust/groth16-bls-verify` and `rust/plonk-bls-verify` do this with
`Statement::risc0_v3_2_0_ok(image_id, journal)`, or `Statement::risc0_v3_2_0(claim_digest)` for a
claim digest computed elsewhere; `groth16bls verify --claim-digest HEX` does it in Go.

- inputs 0,1 == `split(ALLOWED_CONTROL_ROOT)` where `ALLOWED_CONTROL_ROOT =
  361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775` (the standard poseidon2 root,
  risc0 v3.2.0) - as scalars: low =
  `0000000000000000000000000000000046c0c8b451bbe5bc384fc9785b9e1e36`, high =
  `0000000000000000000000000000000075d7d04334a357b80b50571a6b2ede4a`.
- input 4 == `BLS_IDENTITY_CONTROL_ID =
  b182a24d3d021653422be786870772450d060df2b675058b20e126da17144350` (as `digest_to_fr`:
  `50431417da26e1208b0575b6f20d060d4572078786e72b425316023d4da282b1`; risc0 v3.2.0 BLS fork).
- The risc0 v3.1.0 values (`e6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d`,
  `acb4279b0e36f4c80040b8f019ebf13b751b6afeede44e5d320dbd3811e8070d`) must no longer be accepted: the
  v3.1.0 recursion circuit is affected by risc0 GHSA-2hwm-f3w3-mqh4 (fixed in v3.2.0).
- The risc0 v3.0.5 values (`a54dc85ac99f851c92d7c96d7318af41dbe7c0194edfcc37eb4d422a998c1f56`,
  `5b53e73e4d7c7a440567053460d07f582c62b6b9dafd1cb6e116092068409368`) must no longer be accepted: the
  v3.0.5 recursion/rv32im circuits are affected by risc0 GHSA-g6qg-9j8p-7j87 and the v3.1.0 fixes.
- inputs 2,3 == `split(claim_digest)` where the relying party computes `claim_digest` itself. For a
  run that halted with exit code 0 and has no assumptions this is
  `ReceiptClaim::ok(image_id, journal).digest()`, RISC0's tagged-struct digest (the journal is committed
  inside `output = digest(sha256(journal), assumptions)`); the Rust verifiers compute it as
  `receipt_claim_ok_digest(image_id, journal)`.

`make verify-constants` checks the circuit's `controlRootWords` and `blsIdentityControlIDFr` against
the pinned risc0 `control_id.rs` digests.

## In-circuit bindings

1. `split(seal inner control_root) == (control_root_low, control_root_high)`
2. `split(seal claim_digest) == (claim_digest_low, claim_digest_high)`, each SHA half `< 2^16`
3. `seal code_root == control_id`

The seal-emitted values are NOT freely-witnessed: they are read from the seal `globals` after the
seal has been ingested (canonical), Merkle-committed, and FRI-verified by `VerifyReceipt`.
