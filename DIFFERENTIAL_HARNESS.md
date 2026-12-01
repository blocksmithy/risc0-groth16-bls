# Differential verification harness

Status: **v1 implemented** (Phases 0-2) on risc0 v3.1.0 / gnark v0.16.5. Phase 3 (more guest
programs) is open.

The harness is the full **accept/reject differential** between the in-circuit verifier and the
authoritative RISC0 Rust verifier. ENGINEERING.md §1 sets the correctness target: the circuit must
*"accept exactly the set of seals the pinned Rust verifier accepts, for the supported verifier
parameters: nothing more, nothing less."* ENGINEERING.md §8 makes the full differential a release
blocker. Before the harness, `make diff` only ran hand-picked rejection tests in-circuit; it never ran
RISC0 and never probed the accept side, so it could not find an **accept-superset** bug (a constraint
that is too loose).

## Running it

```sh
make diff        # corpus -> circuit oracle -> RISC0 oracle -> differ; about 5 minutes
```

`make diff` regenerates `build/diffharness/` (corpus, `circuit.json`, `risc0.json`) and fails on any
unexplained difference. Without the fork clone (`RISC0_CLONE`, default `../risc0-poseidon-bls`) it
runs Phase 1 only: the circuit against the predicted RISC0 verdicts. `go test ./diffharness/` runs the
fast checks; `DIFFHARNESS_SOLVE=1` adds a real R1CS solve of two seals.

## What it checks

For every seal `s` in the corpus, against one fixed statement (the risc0 v3.1.0 control root
`e6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d`, the BLS identity control id
`acb4279b0e36f4c80040b8f019ebf13b751b6afeede44e5d320dbd3811e8070d`, and the committed seal's claim digest
`c6fa1f400c3a610f31cefbad06493e283ff6c1b50fc6fb9d526be2bc70e94e7f`):

```
circuit_accepts(s) == risc0_accepts(s)
```

The statement is fixed on both sides because a relying party checks the proof against those
values: a seal that proves a different claim must count as a rejection, on both sides.

## Architecture

**Corpus** (`go/diffharness/corpus.go`, `make diff` writes it to `build/diffharness/corpus/`).
Deterministic (fixed seed). Base = `testdata/identity_bls/seal.bin`. Every case carries its predicted
verdict and, for the circuit, the stage at which it must reject. The seal layout is derived
independently from RISC0's read order (`layout.go`) and cross-checked against `go/stark`'s parser.

**Oracle A, the circuit** (`go/diffharness/circuit.go`). The seal goes through `stark.AssignReceipt`
exactly as for the prover (rejection there = stage `assign`: length, po2, encoding canonicality), the
public inputs are pinned to the statement, and the **compiled production R1CS**
(`ReceiptTemplate(50)`, the constraint system the ceremony keys, not gnark's test engine) is solved
with honest hints (rejection = stage `solve`). The bsb22 commitment placeholder is replaced by a
deterministic stand-in so verdicts are reproducible.

**Oracle B, RISC0** (`rust/risc0-seal-oracle`). Builds the `SuccinctReceipt` that `identity_bls`
returns for the seal (hashfn `poseidon_bls`, control id in its depth-8 control group, claim pruned to
the statement's digest, the matching verifier parameters) and calls the pinned fork's own
`SuccinctReceipt::verify_integrity_with_context`. Nothing of the verifier is reimplemented; a panic
counts as a rejection. The crate depends on the fork clone by path and is built only by
`make diff` / `make diff-risc0`. Its computed control-group root
`397b3eebd8db4628b5eb6d3a049800e37a88cbb095789f26c63635f9aa5c9561` equals the control root of the real
identity_bls receipt (printed by the fork's fixture-dump run).

**Differ** (`go/diffharness/differ.go`). Joins on case id and fails if an oracle verdict is missing, if
the two oracles read different bytes (each reports the SHA-256 of the file it read), if circuit and
RISC0 disagree, or if a verdict differs from the corpus prediction (a wrong prediction is fixed in the
corpus, not ignored).

## Corpus (106 cases)

| Family | Cases | Mutation | Expected (both oracles) |
|---|---:|---|---|
| positive | 1 | the committed seal | accept |
| length | 4 | truncate a word, append a word, drop the last query, empty | reject (circuit: assign) |
| po2 | 3 | committed po2 set to 0, 17, 19 | reject (assign) |
| globals | 8 | control-root word, its padding word, claim-digest halves changed; two encoding twins | reject (solve / assign) |
| prefix regions | 28 | every group top, U coefficients, FRI round tops, final layer: first and last element changed, first element encoding twin | reject (solve / assign) |
| query openings | 44 | every leaf and path of queries 0 and 49 changed, query 0 encoding twins, two regions of query 25 | reject (solve / assign) |
| structure | 2 | query openings swapped / duplicated | reject (solve) |
| random | 16 | seeded single-value changes anywhere but the po2 word | reject (solve) |

"Changed" keeps the encoding canonical (field word stays below P, digest below r), so the rejection
must come from the proof checks. An "encoding twin" keeps the value but makes the encoding
non-canonical (field word + P, digest + r): RISC0 rejects it at its read boundary, and so must the
seal parser. These are the cases where the oracles diverged before 2026-11-30 (D1).

## Results (2026-12-01, risc0 fork `0ad5251a8573b7620f74ae0fe6fe292b91d12eac`, circuit 5,898,962 R1CS)

- **106 cases, 0 failing.** RISC0 accepts exactly the base seal, as does the circuit; all 105
  mutations are rejected by both, every one at the predicted circuit stage (32 assign, 73 solve).
- RISC0's reasons match the mutation: encoding twins and length cases "invalid receipt format", value
  changes "verification indicates proof is invalid", code-group top changes "control_id mismatch".
- **The harness catches an accept-superset bug.** With the seal parser's canonicality checks removed
  (a temporary local edit, the pre-2026-11-30 behaviour behind D1), `make diff`'s differ fails with
  exactly 25 cases: every encoding twin is accepted by the circuit and rejected by RISC0
  (`DIVERGENCE`); the other 81 cases still agree.

## Divergence allowlist

The differ tolerates no divergence. These are pinned but cannot be exercised by the corpus
(`Allowlist` in `differ.go`, the twin of SOUNDNESS.md "Accepted divergences"):

- **D1 `is_digest_valid` (accept-superset): closed 2026-11-30.** The seal parser now rejects digests
  >= r and field words >= P, as RISC0 does; the encoding-twin cases check it.
- **D2 po2 pinned to 18 (circuit stricter).** Not exercisable: identity_bls always proves at recursion
  po2 18, and a seal for another po2 has another length, which both oracles reject.
- **D4 zero `E4Inv` divisor (circuit stricter, completeness only).** Not exercisable by seal mutation:
  it needs a query point where a DEEP/FRI divisor vanishes, which the transcript does not let a seal
  choose. Audit-only.

The circuit does not narrow by program or control root in-circuit: `BindClaim` binds the code root
and the control-root globals to public inputs, and the relying party checks those. Grinding/PoW is
absent from RISC0's `fri_verify`; `hashfn` is receipt metadata, not part of the seal.

## Limits

- **One base seal, one guest program.** The accept side is exercised by a single valid seal; every
  other case is a near-miss of it. Phase 3 below broadens this.
- **Honest-hint solving.** The circuit oracle asks whether the honest prover finds a satisfying
  witness. Whether a dishonest prover could satisfy the R1CS for a seal RISC0 rejects (free or
  forgeable hints) is the subject of the R1CS under-constraint audit (SOUNDNESS.md §11), not of this
  harness.
- **Sampling.** Every surface has near-misses, but not every word: the harness is empirical, not a
  proof of equivalence.

## Phase 3 (open): accept-set breadth

Prove more guest programs (different journals and claims) through the fork's public `identity_bls`
entrypoint, add their seals as further positives (each with its own claim digest in the statement),
and report which constraint surfaces have a near-miss that flips exactly one oracle.
