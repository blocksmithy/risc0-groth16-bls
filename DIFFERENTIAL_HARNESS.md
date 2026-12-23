# Differential verification harness

Status: **v1 implemented** (Phases 0-2) on risc0 v3.2.0 / gnark v0.16.5, with wrong-statement cases,
mutation testing and six extra valid seals (Phase 3), one of them from a run with a 200-byte journal.
Open: seals from other guest programs (Phase 3) and a crafted-proof corpus (Phase 4).

The harness is the full **accept/reject differential** between the in-circuit verifier and the
authoritative RISC0 Rust verifier. The correctness target is that the circuit accepts exactly the set
of seals the pinned Rust verifier accepts, for the supported verifier parameters: nothing more,
nothing less. Before the harness, `make diff` only ran hand-picked rejection tests in-circuit; it never ran
RISC0 and never probed the accept side, so it could not find an **accept-superset** bug (a constraint
that is too loose).

## Running it

```sh
make diff        # corpus -> circuit oracle -> RISC0 oracle -> differ; about 5 minutes
make diff-plonk  # the same corpus through the PLONK constraint system; about 10 minutes
```

`make diff-plonk` compiles the circuit with gnark's sparse builder, the form the PLONK key is made
for, and compares it with the committed RISC0 verdicts (`testdata/diffharness/risc0_250.json`). The
R1CS and the PLONK system come from the same Go code but from different gnark frontends, so each is
checked. Recorded verdicts: `circuit_250.json` (R1CS, 3,228,905 constraints) and
`circuit_plonk_250.json` (PLONK, 7,794,851 gates), both 250 cases with no divergence.

`make diff` regenerates `build/diffharness/` (corpus, `circuit.json`, `risc0.json`) and fails on any
unexplained difference. `make diff-mutants` (after `make diff`, about 45 minutes) runs the mutation
testing below. Without the fork checkout the oracle builds against (`ORACLE_CLONE`,
`../risc0-poseidon-bls-3.2.0-ref`, fixed by the oracle's Cargo path dependencies) it
runs Phase 1 only: the circuit against the predicted RISC0 verdicts. `go test ./diffharness/` runs the
fast checks; `DIFFHARNESS_SOLVE=1` adds a real R1CS solve of two seals.

## What it checks

For every seal `s` in the corpus, against one fixed statement (the risc0 v3.2.0 control root
`361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775`, the BLS identity control id
`b182a24d3d021653422be786870772450d060df2b675058b20e126da17144350`, and the committed seal's claim digest
`f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f7`):

```
circuit_accepts(s) == risc0_accepts(s)
```

The statement is fixed on both sides because a relying party checks the proof against those
values: a seal that proves a different claim must count as a rejection, on both sides. The
`statement` cases vary it instead of the seal. The circuit side converts a statement to public
inputs as a relying party does (`split_digest`; `digest_to_fr` for the control id, rejecting values
>= r, so a different 32-byte control id cannot alias to the same public input).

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
`make diff` / `make diff-risc0`. Its computed control-group root is
`bc1292db13b1aeea73d142a14ad2af48fbbba943c5ba93cd4ed5dcc03a9b4069`.

**Differ** (`go/diffharness/differ.go`). Joins on case id and fails if an oracle verdict is missing, if
the two oracles read different bytes (each reports the SHA-256 of the file it read), if circuit and
RISC0 disagree, or if a verdict differs from the corpus prediction (a wrong prediction is fixed in the
corpus, not ignored).

## Corpus (250 cases)

The committed seal (`testdata/identity_bls/seal.bin`) gets the full family below (118 cases). Each of
the six extra valid seals (`testdata/identity_bls/extra/`, Phase 3) gets a lighter set of 22: the seal
under its own claim (accept), its claim with one bit flipped, 16 seeded random value changes and 4
seeded encoding twins.

| Family | Cases | Mutation | Expected (both oracles) |
|---|---:|---|---|
| positive | 1 | the committed seal | accept |
| statement | 12 | the committed seal against a wrong statement: claim digest (bit flips, swapped halves, the v3.0.5 and v3.1.0 seals' claims), control root (v3.0.5, v3.1.0, bit flip), control id (v3.0.5, v3.1.0, BN254 identity, BLS identity + r) | reject (circuit: solve; the + r case at statement conversion) |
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

## Results (2026-12-17, risc0 fork `4bd99aefa17cae1fa5e3a099123a2f7e11ecfca8`, circuit 3,228,905 R1CS)

`4bd99aef` is the head of the fork's branch `bls-3.2.0` and carries the signed tag `v3.2.0-bls.1`. It differs from
`880a2609aaa2bf222ddf08cdb411be68c5821ed9`, where the seals and tables come from, only in
`verify_bls.rs`, `zkvm/src/receipt/groth16.rs` and the BLS Groth16 test data; the RISC0 oracle's
verdicts on both commits are identical (accept, stage and reason). Two runs of the circuit oracle on
the same seals reported a different first unsatisfied constraint in two cases (#569238 instead of
#569239); accept and stage did not change. The differ checks the circuit's accept and stage against the
prediction and its accept against RISC0's (`go/diffharness/differ.go`); reasons are only printed.

- **250 cases, 0 failing.** RISC0 and the circuit accept exactly the seven valid seals (the committed
  one and the six extra ones); both reject all 243 other cases, every one at the predicted circuit
  stage. (The committed seal's family alone: 118 cases, 32 assign, 84 solve, 1 statement.)
- The v3.1.0 control root and control id, which GHSA-2hwm-f3w3-mqh4 makes unsafe, are rejected by both.
- RISC0's reasons match the mutation: encoding twins and length cases "invalid receipt format", value
  changes "verification indicates proof is invalid", a wrong claim "journal digest mismatch detected", a
  wrong control root or id and code-group top changes "control_id mismatch". For the control id + r
  statement, RISC0 panics computing the control-group root (poseidon_bls `hash_pair` on a digest >= r);
  a panic counts as a rejection.
- The verdicts are committed: `testdata/diffharness/circuit_250.json` and `risc0_250.json`. Each verdict
  has the SHA-256 of the seal file it judged.

The same 250 cases on the circuit before it was made smaller (2026-12-16, 5,896,298 R1CS) gave the same
verdicts, case by case; only the constraint numbers in the reasons differ.

The first run (2026-12-01, risc0 v3.1.0, 225 cases, circuit 5,898,962 R1CS) also had no failing case.
On it, **the harness was shown to catch an accept-superset bug**: with the seal parser's canonicality
checks removed (a temporary local edit, the pre-2026-11-30 behaviour behind D1), the differ failed with
exactly the 25 encoding twins of the then 106-case corpus (`DIVERGENCE`); the other 81 cases agreed.

## Mutation testing (`make diff-mutants`)

How strong is the corpus? Each mutant (`go/diffharness/mutants.go`) removes one check from a copy
of the module; `cmd/diffmutants` builds the circuit oracle from that copy, reruns it on the corpus
and diffs against the RISC0 verdicts (a circuit mutant cannot change those). A mutant is *killed* if
the differential fails. Every mutant records its expected outcome and the run fails if any outcome
changes, so the mutation score is pinned too. Measured 2026-12-17 on the 3,228,905-R1CS circuit with
the 250-case corpus; the outcomes are the same as on v3.1.0 (2026-12-01):

| Check removed | Outcome | Killed by / why it survives |
|---|---|---|
| claim: control-root binding | killed | 3 statement cases |
| claim: claim-digest binding | killed | 11 statement cases |
| claim: code root = control id | killed | 3 statement cases |
| Merkle: root compare | killed | 88 path and random cases (siblings feed no other check) |
| transcript: check-root commit | killed | all 7 valid seals (challenges diverge from RISC0's) |
| driver: po2 pin | survives | masked: the seal parser rejects po2 != 18 first |
| BabyBear: canonicality predicate | survives | masked: the seal parser rejects encoding twins first (the in-circuit check is defence in depth) |
| claim: 16-bit half checks | survives | needs an otherwise valid seal with a half >= 2^16 (crafted proof) |
| sponge: divmod remainder range | survives | needs a dishonest hint (R1CS audit domain) |
| DEEP-ALI validity | survives | needs a crafted proof |
| FRI goal consistency | survives | needs a crafted proof |
| FRI final layer | survives | needs a crafted proof |

Two findings:

- The three claim-binding mutants are killed **only** by the `statement` cases: the first corpus
  (106 cases, without them) would not have noticed the claim or control binding being deleted.
- The **algebraic STARK checks** (DEEP-ALI validity, FRI) cannot be tested by seal mutations: any
  changed seal value breaks a Merkle opening or the transcript before it reaches them. Their
  correctness rests on the real-seal KATs with negatives (`TestComputeCheckRealSeal`,
  `TestVerifyFRIQueryReal`, ...) and the constraint map, not on this harness. Testing them
  differentially needs seals that are consistent everywhere except in the algebra, i.e. seals from a
  modified RISC0 prover (for example a trace cell corrupted after witness generation, with the proof
  completed honestly from there).

## Divergence allowlist

The differ tolerates no divergence. These are pinned but cannot be exercised by the corpus
(`Allowlist` in `differ.go`):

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

- **Seven valid seals, one guest program.** The accept side is six independently randomized proofs of
  one run of RISC0's test guest `MULTI_TEST` (mode `BusyLoop`, empty journal) and one proof of another
  run of it (mode `Echo`, 200-byte journal), so two distinct claims; every other case is a near-miss of
  one of them. Other guest programs are still open (Phase 3).
- **Honest-hint solving.** The circuit oracle asks whether the honest prover finds a satisfying
  witness. Whether a dishonest prover could satisfy the R1CS for a seal RISC0 rejects (free or
  forgeable hints) is the subject of a separate under-constraint audit of the constraint system, not
  of this harness.
- **Sampling.** Every surface has near-misses, but not every word: the harness is empirical, not a
  proof of equivalence.
- **Near-misses only.** Seal mutations cannot reach the algebraic checks (see mutation testing);
  that needs a crafted-proof corpus.

## Phase 3: accept-set breadth

More valid seals catch completeness bugs: the circuit rejecting a valid seal whose values hit an edge
case. Every proving run randomizes the seal (inner lift/join proofs, trace, query positions,
openings), so even re-proving one guest widens the accept side.

**Done (2026-12-16, risc0 v3.2.0):** six extra seals, `testdata/identity_bls/extra/seal_{1..6}.bin` with
`extra.json` (file, SHA-256, claim digest).

- Seals 1 to 5 are more proofs of the committed seal's run, with the same claim digest. They come from
  the fork's `dump_identity_bls_fixture` test, which verifies each receipt with RISC0 before writing it.
  `tools/gen_extra_seals.sh` runs the same test on a copy of the fork. It is pinned to the fork commit
  plus the dump code (`06ebab74a62b2b460b51b4a6d7d726755dfc6b4f`) and has not been run on v3.2.0: these
  five seals were made directly in the fork's worktree.
- Seal 6 is a proof of the same guest in another mode, with a 200-byte journal (`seal_6.journal.bin`; image ID and claim
  digest in `seal_6.fixture.txt`).

Each seal is judged against its own claim, which `TestExtraSeals` checks against the seal's globals.
`make diff` uses the extra seals whenever `extra.json` is present.

**Open:** seals from other guest programs and with other exit codes.

## Phase 4 (open): crafted proofs

Seals from a modified RISC0 prover that are consistent everywhere except in one algebraic check (a
corrupted trace cell, a wrong FRI fold, a wrong final-layer coefficient), with the rest of the proof
completed honestly. RISC0 must reject each; so must the circuit. These are the only cases that can
kill the DEEP-ALI and FRI mutants above.
