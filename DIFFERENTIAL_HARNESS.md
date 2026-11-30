# Differential verification harness — workstream plan

Status: **planning** · Branch: `differential-harness` (off `main`) · Owner: TBD

This document is the charter for the full **accept/reject differential** between the in-circuit
verifier and the authoritative RISC0 Rust verifier. It defines the destination (v1) first, then a
staged path. Going in steps is fine; this says where we are headed so no step is a dead end.

---

## 1. The gap we are closing

ENGINEERING.md §1 sets the correctness target verbatim: the circuit must *"accept exactly the set of
seals the pinned Rust verifier accepts, for the supported verifier parameters: nothing more, nothing
less."* ENGINEERING.md §8 makes the full differential a **release blocker**.

What exists today ([`make diff`](Makefile)) is only the **negative half**: a fixed, hand-picked set
of single-mutation seals asserted to reject **in-circuit only**. It never runs the RISC0 verifier, and
it never probes the **accept** side. Its structural blind spot is an **accept-superset bug** — a
constraint that is accidentally *too loose*, so the circuit accepts a seal RISC0 would reject. A
hand-picked reject list cannot find that; only a mechanical oracle over a broad corpus can.

A recent manual re-verification narrowed the *known* accept-superset divergence to a single item
(`is_digest_valid`, see §5). That conclusion rests on audit reasoning, not on a mechanical oracle.
This harness turns "we argued it" into "we measured it, on every input, in CI."

## 2. End state — v1 definition of done

A deterministic, reproducible harness such that, for a corpus of `identity_bls` seals `S`:

```
for every s ∈ S:   circuit_accepts(s) == risc0_accepts(s)        (modulo the pinned allowlist §5)
```

v1 is done when all of the following hold:

- **Two independent oracles** exist (§3): the Go circuit solver, and the actual upstream RISC0 Rust
  verifier — not a reimplementation of it.
- **A seeded, category-targeted corpus** (§4) covers every constraint surface with at least one
  near-miss mutation, plus the encoding-level near-misses that exercise the allowlist itself.
- **A differ** joins the two verdict streams, applies the **divergence allowlist** (§5), and **fails**
  on any unexplained mismatch — *and* fails if a pinned divergence stops occurring on its designated
  seed (so the allowlist cannot silently rot).
- Wired into `make diff` (gated on `RISC0_CLONE`), deterministic (seeded; no `Date`/`rand`), and
  cross-referenced from SOUNDNESS.md's "Accepted divergences" so the two never drift.

Non-goals for v1: exhaustive accept-set breadth across many guest programs (that is §6 Phase 3);
formal proof of equivalence (the harness is empirical, bounded by the corpus).

## 3. Architecture — two oracles + a differ

### 3.1 Oracle A — the circuit (this repo, no Rust needed)

```
circuitVerdict(seal []uint32) -> Verdict{Accept bool, Stage string, Reason string}
```

- `stark.AssignReceipt(seal, 50)` — a `ValidateSeal`/parse error ⇒ `Reject{Stage:"assign"}`
  (this is where wrong length / trailing data / wrong committed po2 are caught, structurally, by the
  fixed-size witness arrays).
- `test.IsSolved(stark.ReceiptTemplate(50), witness, BLS12-381)` — `nil` ⇒ `Accept`; a constraint
  failure ⇒ `Reject{Stage:"solve"}`.
- Solver-only (seconds/seal), no Setup/Prove. A release variant MAY run full prove+verify on the
  accept set; the solver verdict is identical to a real prover's accept/reject because it is the same
  constraint system.

### 3.2 Oracle B — RISC0 Rust (the pinned fork, `RISC0_CLONE`)

A small `verify_seal` binary in `risc0-poseidon-bls` that reads a `seal.bin`, runs the **actual**
`risc0_zkp` verify path for the `identity_bls`/`poseidon_bls` succinct receipt, and prints
`{"accept": bool, "reason": "..."}`. It is the authority; we never diff against a second copy of our
own logic.

### 3.3 Corpus generator (this repo)

Deterministic, seeded. Base = `testdata/identity_bls/seal.bin` (the known accepting seal). Emits one
mutation descriptor per generated seal, organized by constraint surface (§4).

### 3.4 Differ

Joins on `seal_id`; classifies each into `{agree-accept, agree-reject, circuit-only-accept,
risc0-only-accept}`; applies the allowlist (§5); a residual mismatch fails. An allowlisted divergence
that did **not** occur on its designated seed also fails (anti-rot).

## 4. Corpus taxonomy

Most random mutations are rejected trivially by both sides; the value is in **targeted near-misses**,
one per surface, plus the **encoding-level** mutations that are the only place the two oracles may
legitimately diverge.

| Surface | Mutation | RISC0 | Circuit | Note |
|---|---|---|---|---|
| (none) real seal | — | accept | accept | the load-bearing positive |
| globals field word | flip to a different canonical value | reject | reject | breaks the STARK |
| globals field word | set non-canonical (≥ p) | reject | reject (`IngestElem`) | canonicality |
| globals[32] po2 | set ≠ 18 | accept\* | reject | **divergence D2** (\*if RISC0 accepts other po2) |
| group top / sibling digest | tamper (canonical) | reject | reject | breaks Merkle opening |
| group top / sibling digest | non-canonical encoding (≥ r) | reject | **accept** | **divergence D1** (`is_digest_valid`) |
| U-coeff word | non-canonical | reject | reject | canonicality |
| FRI leaf / final coeff | tamper | reject | reject | breaks fold / final layer |
| query path sibling | tamper | reject | reject | breaks opening |
| seal | truncate / append a word | reject | reject (assign) | fixed-size arrays |

The **D1 and D2 rows are the point**: they are the only rows where the oracles are *expected* to
differ, so they validate the allowlist itself. If we cannot construct a seal that actually exhibits a
row (notably D1's non-canonical digest), that is recorded as a limitation, not silently dropped.

## 5. Divergence allowlist (single source of truth)

The in-circuit accept set differs from RISC0's by exactly these, and the harness encodes them
declaratively (generator + expected verdicts + rationale). This list is the machine-checkable twin of
SOUNDNESS.md "Accepted divergences":

- **D1 — `is_digest_valid` (accept-superset, benign).** A digest whose 32-byte encoding is ≥ r:
  RISC0 rejects; the circuit carries digests as Fr wires (reduced mod r) and accepts. Benign because
  the proven public outputs (`claim_digest`, `control_root`, `control_id`) derive **only** from
  `IngestElem`-canonical globals and the re-derived code root — never from a digest wire — so it
  proves the *same* claim.
- **D2 — po2 narrowing (reject-superset / stricter).** The circuit pins `globals[32] == decode(18)`;
  any other po2 is rejected even if RISC0's parameter range would accept it.
- **D4 — `E4Inv` zero divisor (reject-superset / completeness-only).** A zero FRI/DEEP divisor makes
  the circuit unsatisfiable vs RISC0's silent-0; only reachable on a dishonest query point.

Deliberately **not** divergences (clarification that sharpens the audit): the circuit does **not**
narrow by program or control root in-circuit — `BindClaim` binds `code_root` and the even globals to
the `control_id` / `control_root` **public inputs** (no constant compare); that narrowing is the
on-chain verifier's job. So the only in-circuit narrowing is **D2**. Grinding/PoW is genuinely absent
in RISC0's `fri_verify` (correctly omitted, not a divergence). `hashfn` is metadata the seal does not
carry; the circuit is hard-wired to `poseidon_bls`.

## 6. Phased delivery

- **Phase 0 — circuit oracle + corpus (this repo, no Rust).** Oracle A (§3.1) + the seeded corpus
  generator (§3.3) + a checked-in golden "verdict manifest" over the full corpus. Deliverable:
  `go test ./.../diffharness` reproduces the circuit verdict deterministically; immediately
  supersedes the hand-picked negative suite with a mechanically generated, broader one.
- **Phase 1 — predicted-oracle differential (this repo, no Rust).** A spec-derived "expected RISC0
  verdict" per mutation class + the differ + the allowlist (§5). Deliverable: a self-contained
  differential that fails on accept-superset regressions using the prediction as a stand-in oracle —
  CI-able without the fork. Weaker than ground truth (a prediction can be wrong); it is scaffolding
  and regression value, not authority.
- **Phase 2 — true Rust oracle (needs `RISC0_CLONE`).** The `verify_seal` binary (§3.2) + a driver
  that shells out per corpus seal + the real two-sided differ wired into `make diff`, gated on
  `RISC0_CLONE`. Deliverable: the real differential; it confirms or corrects every Phase-1 prediction
  and the allowlist. **This is v1.**
- **Phase 3 — accept-set breadth (stretch).** Re-prove additional guest programs (distinct
  journals/claims) to broaden the accept side beyond mutations of one seal, plus a constraint-coverage
  report: which surfaces have a near-miss that flips exactly one oracle (the "load-bearing constraint"
  map).

## 7. Risks & open questions

- **Constructing D1 / D4 seals.** A non-canonical digest (D1) or a zero `E4Inv` divisor (D4) may need
  deliberate crafting rather than random mutation. If a row is infeasible to realize, document why and
  fall back to audit-only for that row (do not pretend it is covered).
- **Solver vs prover fidelity.** `test.IsSolved` must reject exactly when a real prover would. It
  should (same R1CS); a release gate adds a full prove+verify on the accept set to confirm.
- **Prediction drift (Phase 1).** The Phase-1 predicted oracle is only as good as the spec reading;
  Phase 2 is what makes verdicts authoritative. Phase 1 must never be presented as ground truth.
- **Determinism / CI.** Everything seeded; no network, no `Date.now`/`rand`. Phases 0–1 run in this
  repo's CI unconditionally; Phase 2 is gated on the fork checkout, like the existing
  `verify-constants` and `kat-regen` targets.
