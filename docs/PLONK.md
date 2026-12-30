# PLONK backend

`groth16bls` can prove the receipt circuit with PLONK instead of Groth16. Both prove the same circuit (`go/stark`) for
the same `identity_bls` seal and the same five public inputs; `public.portable.bin` is byte for byte the same file. Only
the keys and the proof differ. Groth16 stays the default.

```
groth16bls setup  --format plonk --commons commons.bin [--keys DIR]
groth16bls prove  --format plonk --seal seal.bin [--keys DIR] [--out DIR]
groth16bls verify --format plonk --claim-digest HEX --proof proof.portable.bin [--public public.portable.bin] [--vk vk.portable.bin]
groth16bls circuit-id --format plonk [--check]
```

The keys directory is `--keys`, else `$RISC0_PLONK_BLS_HOME`, else `~/.risc0/plonk-bls`. It is never the Groth16
directory, because both hold a `pk.bin`.

`verify` checks a statement, not a file of public inputs. `--claim-digest` is the 32-byte claim digest the caller
expects, in hex (`ReceiptClaim::ok(image_id, journal).digest()` for a successful run); `verify` adds the risc0 v3.2.0
control root and control ID, prints the five public inputs and the sha256 of the verifying key, and checks the proof
against them. `--public`, if given, must hold the same five inputs; `verify` names the first input that differs.

## Keys without a ceremony

The verifying key is a deterministic function of the circuit and of public KZG parameters. Nothing in it is secret,
so everyone makes their own keys with `setup` and arrives at the same verifying key. This build pins it:
`go/plonkbls/key.json` and `go/plonkbls/vk.portable.bin`. `setup` reports an error if its result is different,
`prove` refuses any other key before it starts, and `verify` uses the pinned key unless `--vk` names another.
`--dev` makes and accepts insecure keys from a τ chosen on the spot.

What has to be trusted is that nobody knows τ behind the KZG parameters. They are the powers of τ from phase 1 of the
Filecoin ceremony (`challenge_19`), the same source as phase 1 of our Groth16 ceremonies, so this is no new
assumption. `setup` reads them from a sealed phase-1 file in gnark's `SrsCommons` format (`commons.bin`, power 23,
sha256 `19ad059f0bc70ef0b9d9861bb6fd5d9a1491d8bf6ac285b4d5764ecdb12c169a`). It does not trust the file:

- `[τ]₂` must be the pinned Filecoin value (`plonkbls.FilecoinTauG2`).
- A pairing check shows that the G1 points are the powers of that τ, so `[τ]₂` determines all of them.
- Every point is checked to be on the curve and in the subgroup; the Lagrange form is checked against the powers.

## Pinned key (risc0 v3.2.0, circuit 3,228,905 R1CS / 7,794,851 gates)

| | |
|---|---|
| Domain | 2²³ (8,388,608) |
| `scs_sha256` | `f492de774e6a598f6103de2c4ec06f4f95087603cc3da96a4523d18a2e26d781` (146,174,064 bytes) |
| `vk.portable.bin` sha256 | `818286534486c58b9b47e1b3e013c8b912d5fbba26bd7ecc95bea4689ce37f1d` (624 bytes) |
| `pk.bin` | 1,610,662,904 bytes, uncompressed points so that it loads in seconds |

Measured 2026-12-17 on a shared 16-thread machine (other jobs running): `setup` 28.7 min, peak 9.9 GB, nearly all
of it in reading and converting the parameters; `prove` 1 min 43 s at about 9.5 cores, peak 15.5 GB.

## Portable PLONK v1

Integers are big-endian, scalars are 32 bytes big-endian and below r, points are compressed (Zcash/IETF). Every byte
counts: non-canonical encodings and trailing bytes are refused.

Verifying key (624 bytes with one commitment):

```
"BLSPLNK1"(8) || u64 n || u32 nbPublic || ω(32) || u(32)
|| [S1] [S2] [S3] [Ql] [Qr] [Qm] [Qo] [Qk] (48 each)
|| u32 nC || for j < nC: [Qcp_j](48) || u64 row_j
|| [τ]₂(96)
```

n is the domain size, ω its generator, u the coset shift of the permutation argument, row_j the gate of commitment j
counted after the nbPublic public-input rows. The KZG key uses the standard generators of G1 and G2.

Proof (740 bytes with one commitment):

```
[L] [R] [O] [Z] [H0] [H1] [H2] (48 each)
|| u32 nC || for j < nC: [Bsb22_j](48)
|| [W_ζ](48) || (6+nC) values at ζ: lin, l, r, o, s1, s2, qcp_j (32 each)
|| [W_ζω](48) || z(ζω)(32)
```

Public inputs: the same format as for Groth16 (`u32 5 || u32 1 || five scalars`).

The Fiat-Shamir transcript is gnark's (v0.16.5): SHA-256 challenges γ, β, α, ζ over the uncompressed points, the
commitment hash with domain separator `BSB22-Plonk`, and the KZG folding challenge. `rust/plonk-bls-verify` is an
independent `no_std` implementation; it checks the two openings with separate pairings instead of gnark's random
batching.

## What the checks cover

- The 250-case comparison with RISC0 and the mutation run examined this circuit. PLONK compiles the same gadgets
  with gnark's other frontend, so the 250-case comparison was also run on this form (7,794,851 gates): the same 7
  accepted and 243 rejected seals as RISC0, no divergence (branch `differential-harness-small-circuit`,
  `make diff-plonk`). The mutation run used the R1CS form.
- `make pipeline-e2e-plonk` proves the real seal under the pinned key, verifies it in Go and Rust, and checks that
  each wrong statement, key, proof and public input is refused with its expected error.
- `go/plonkbls` tests: a small circuit with one commitment, every changed byte of key, proof and public inputs
  refused, a false statement cannot be proven, hostile counts, wrong parameter files refused, setup deterministic.
- `rust/plonk-bls-verify` tests: two real receipts under the pinned key, the public inputs computed from RISC0's
  digests, every bit of the statement bound, every changed byte refused, each of the two openings checked.
