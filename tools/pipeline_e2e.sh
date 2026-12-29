#!/usr/bin/env bash
# Full Groth16Bls pipeline e2e: the REAL identity_bls seal -> groth16bls (dev) setup + prove ->
# portable-v2 artifacts -> INDEPENDENT native Rust verifier accepts -> tampered proof is rejected.
#
# This is the cross-language release gate: it ties the frozen circuit (stark.ReceiptTemplate(50)),
# the Go prover, the portable-v2 serialization, and the native Rust verifier (the on-chain analogue)
# into one chain on a real RISC0 receipt. Unlike cmd/provee2e (which stops at gnark's own Go verify),
# the proof here is checked by a SEPARATE verifier - the meaningful test.
#
# The front half (real guest -> lift -> join -> identity_bls -> seal.bin) is validated separately by
# the Rust e2e test test_recursion_lift_join_identity_bls_e2e; seal.bin is its captured output.
#
# INSECURE: uses `setup --dev` (toxic waste in-memory). Production keys come from the Phase-2
# ceremony. Heavy: the nq=50 circuit is ~4.5M constraints (minutes + GBs of RAM).
#
# Usage:  tools/pipeline_e2e.sh
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GODIR="$REPO/go"
RUSTDIR="$REPO/rust/groth16-bls-verify"
SEAL="$REPO/testdata/identity_bls/seal.bin"
# The ReceiptClaim digest RISC Zero printed when it made this seal (go/stark/claim_test.go,
# risc0ClaimDigest). It comes from RISC Zero's side, not from the prover under test.
CLAIM="f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f7"
# The same digest with its last bit flipped: a statement the proof does not prove.
OTHER_CLAIM="f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f6"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

step() { printf '\n\033[1m>> %s\033[0m\n' "$1"; }

[ -f "$SEAL" ] || { echo "missing seal: $SEAL"; exit 1; }

step "build groth16bls (CPU) + native Rust verifier"
( cd "$GODIR" && go build -o "$TMP/groth16bls" ./cmd/groth16bls )
( cd "$RUSTDIR" && cargo build --release --bin verify_portable >/dev/null 2>&1 )
VERIFY="$RUSTDIR/target/release/verify_portable"

step "groth16bls setup --dev  (compile ReceiptTemplate(50) + INSECURE dev keys)"
"$TMP/groth16bls" setup --dev --keys "$TMP"

step "groth16bls prove --dev  (prove the real identity_bls seal -> portable-v2 artifacts)"
"$TMP/groth16bls" prove --dev --keys "$TMP" --seal "$SEAL" --out "$TMP"
ls -l "$TMP"/{vk,proof,public}.portable.bin

step "native Rust verify  (independent verifier must ACCEPT the fresh proof for RISC Zero's claim)"
"$VERIFY" "$TMP/vk.portable.bin" "$TMP/proof.portable.bin" "$TMP/public.portable.bin" "$CLAIM"

step "groth16bls verify --dev  (the Go verifier must ACCEPT it too; --dev because the key is a dev key)"
"$TMP/groth16bls" verify --dev --claim-digest "$CLAIM" --vk "$TMP/vk.bin" --proof "$TMP/proof.portable.bin" \
    --public "$TMP/public.portable.bin"

step "negative: another claim digest  (both verifiers must REJECT)"
if "$VERIFY" "$TMP/vk.portable.bin" "$TMP/proof.portable.bin" "$TMP/public.portable.bin" "$OTHER_CLAIM"; then
    echo "FAIL: the proof was accepted for another claim digest"
    exit 1
fi
if "$TMP/groth16bls" verify --dev --claim-digest "$OTHER_CLAIM" --vk "$TMP/vk.bin" --proof "$TMP/proof.portable.bin"; then
    echo "FAIL: groth16bls verify accepted the proof for another claim digest"
    exit 1
fi
echo "ok: another claim digest rejected"

step "negative: the dev key without --dev  (groth16bls verify must REJECT)"
if "$TMP/groth16bls" verify --claim-digest "$CLAIM" --vk "$TMP/vk.bin" --proof "$TMP/proof.portable.bin"; then
    echo "FAIL: groth16bls verify accepted an INSECURE dev key without --dev"
    exit 1
fi
echo "ok: dev key refused without --dev"

step "negative: tamper one proof byte  (independent verifier must REJECT)"
cp "$TMP/proof.portable.bin" "$TMP/proof.tampered.bin"
python3 - "$TMP/proof.tampered.bin" <<'PY'
import sys
p = sys.argv[1]
b = bytearray(open(p, "rb").read())
b[40] ^= 1            # flip a bit inside the A point
open(p, "wb").write(b)
PY
if "$VERIFY" "$TMP/vk.portable.bin" "$TMP/proof.tampered.bin" "$TMP/public.portable.bin" "$CLAIM"; then
    echo "FAIL: tampered proof was accepted"
    exit 1
fi
echo "ok: tampered proof rejected"

printf '\n\033[32m=== PIPELINE E2E PASS: real seal -> groth16bls(dev) -> native Rust + Go verify of the statement (accept + reject) ===\033[0m\n'
