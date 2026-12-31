#!/usr/bin/env bash
# PLONK pipeline e2e with the production key: Filecoin phase-1 parameters -> groth16bls setup --format plonk
# (must give the pinned verifying key) -> prove the REAL identity_bls seal -> the Go verifier and the
# independent native Rust verifier accept RISC Zero's statement and reject a wrong claim, a tampered proof
# and a key that is not the pinned one.
#
# Heavy: compiles ReceiptTemplate(50) as a PLONK constraint system (7,794,851 gates, domain 2^23), builds the
# proving key and proves; about 16 GB of memory at the peak.
#
# Usage:  tools/pipeline_e2e_plonk.sh COMMONS
#   COMMONS  the sealed phase-1 file (gnark SrsCommons, power 23) made from the Filecoin powers of tau;
#            its SHA-256 must be the value pinned below.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GODIR="$REPO/go"
RUSTDIR="$REPO/rust/plonk-bls-verify"
SEAL="$REPO/testdata/identity_bls/seal.bin"
PINNED_VK="$GODIR/plonkbls/vk.portable.bin"
COMMONS="${1:?usage: tools/pipeline_e2e_plonk.sh COMMONS}"
COMMONS_SHA256="19ad059f0bc70ef0b9d9861bb6fd5d9a1491d8bf6ac285b4d5764ecdb12c169a"
# The ReceiptClaim digest RISC Zero printed when it made this seal (go/stark/claim_test.go).
CLAIM="f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f7"
OTHER_CLAIM="f954a01f8b13c8941496294a2f8efff01b4b37a70c0766f436d7d353af0213f6"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

step() { printf '\n\033[1m>> %s\033[0m\n' "$1"; }
flip() { # flip(src, dst, offset): copy src to dst with one bit flipped at offset
    python3 - "$1" "$2" "$3" <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read())
b[int(sys.argv[3])] ^= 1
open(sys.argv[2], "wb").write(b)
PY
}
set_l() { # set_l(src, dst, hex): copy the proof src to dst with its first point, L, replaced by hex (48 bytes)
    python3 - "$1" "$2" "$3" <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read())
new = bytes.fromhex(sys.argv[3])
if len(new) != 48 or b[0:48] == new:
    sys.exit("set_l: the replacement must be 48 bytes and differ from the proof's own L")
b[0:48] = new
open(sys.argv[2], "wb").write(b)
PY
}
# must_reject(description, expected-error ERE, command...): the command has to fail, and its output has to
# name the expected error. A rejection for another reason (a malformed test input, say) fails the gate.
must_reject() {
    local what="$1" want="$2" log="$TMP/reject.log"
    shift 2
    if "$@" > "$log" 2>&1; then
        cat "$log"
        echo "FAIL: $what was accepted"
        exit 1
    fi
    if ! grep -Eq "$want" "$log"; then
        cat "$log"
        echo "FAIL: $what was rejected, but not with the expected error /$want/"
        exit 1
    fi
    echo "ok: $what rejected: $(grep -Eo "$want" "$log" | head -1)"
}

[ -f "$SEAL" ] || { echo "missing seal: $SEAL"; exit 1; }
[ -f "$COMMONS" ] || { echo "missing phase-1 file: $COMMONS"; exit 1; }

step "phase-1 file: SHA-256 must be the pinned value"
got="$(sha256sum "$COMMONS" | cut -d' ' -f1)"
[ "$got" = "$COMMONS_SHA256" ] || { echo "FAIL: $COMMONS has sha256 $got, expected $COMMONS_SHA256"; exit 1; }
echo "ok: $got"

step "build groth16bls (CPU) + native Rust PLONK verifier"
( cd "$GODIR" && go build -o "$TMP/groth16bls" ./cmd/groth16bls )
( cd "$RUSTDIR" && cargo build --release --bin verify_portable >/dev/null 2>&1 )
VERIFY="$RUSTDIR/target/release/verify_portable"

step "groth16bls setup --format plonk  (production keys; setup fails unless the verifying key is the pinned one)"
"$TMP/groth16bls" setup --format plonk --commons "$COMMONS" --keys "$TMP/keys"

step "groth16bls prove --format plonk  (the real identity_bls seal, production key)"
"$TMP/groth16bls" prove --format plonk --keys "$TMP/keys" --seal "$SEAL" --out "$TMP/out"
ls -l "$TMP/out"/{vk,proof,public}.portable.bin
cmp "$TMP/out/vk.portable.bin" "$PINNED_VK"
echo "ok: the proof's verifying key is the pinned key"

step "native Rust verify  (must ACCEPT RISC Zero's claim under the pinned key)"
"$VERIFY" "$TMP/out/vk.portable.bin" "$TMP/out/proof.portable.bin" "$TMP/out/public.portable.bin" "$CLAIM"

step "groth16bls verify --format plonk  (the pinned key built into the binary; must ACCEPT)"
"$TMP/groth16bls" verify --format plonk --claim-digest "$CLAIM" --proof "$TMP/out/proof.portable.bin" \
    --public "$TMP/out/public.portable.bin"

step "negative: another claim digest"
# The public-input file states RISC Zero's claim: the Rust command refuses it at the statement comparison.
must_reject "Rust: another claim digest" "holds another statement: public input 3 \(claim_digest_high\)" \
    "$VERIFY" "$TMP/out/vk.portable.bin" "$TMP/out/proof.portable.bin" "$TMP/out/public.portable.bin" "$OTHER_CLAIM"
must_reject "Go: another claim digest" "VERIFY FAILED: .*algebraic relation does not hold" \
    "$TMP/groth16bls" verify --format plonk --claim-digest "$OTHER_CLAIM" --proof "$TMP/out/proof.portable.bin"
# A public-input file that states the other claim, so the statement comparison passes and the PLONK check
# itself has to reject. Public input 3 (claim_digest_high) is bytes 104..135 of the file; it holds digest
# bytes 16..31 in reverse order, so the last digest byte is at offset 120.
flip "$TMP/out/public.portable.bin" "$TMP/public.other.bin" 120
must_reject "Go: another claim digest, matching public-input file" \
    "holds the statement's five public inputs" \
    "$TMP/groth16bls" verify --format plonk --claim-digest "$OTHER_CLAIM" --proof "$TMP/out/proof.portable.bin" \
    --public "$TMP/public.other.bin"
grep -Eq "VERIFY FAILED: .*algebraic relation does not hold" "$TMP/reject.log" \
    || { cat "$TMP/reject.log"; echo "FAIL: Go did not reject at the PLONK check"; exit 1; }
must_reject "Rust: another claim digest, matching public-input file" "REJECTED: AlgebraicRelation" \
    "$VERIFY" "$TMP/out/vk.portable.bin" "$TMP/out/proof.portable.bin" "$TMP/public.other.bin" "$OTHER_CLAIM"

step "negative: the wire commitment L replaced"
# L is the first 48 bytes of the proof. Three fixed compressed encodings, one per way of refusing it:
#   x = 1: 1 + 4 is not a square mod p, so no point has this x (refused when the proof is decoded);
#   x = 4: a curve point outside the order-r subgroup (refused when the proof is decoded);
#   the G1 generator: a valid point other than L, which changes the transcript (refused by the check).
L_NO_SQRT=800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001
L_OFF_GROUP=800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004
L_GENERATOR=97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb
check_l() { # check_l(name, encoding, Go error ERE, Rust error ERE)
    set_l "$TMP/out/proof.portable.bin" "$TMP/proof.$1.bin" "$2"
    must_reject "Rust: L = $1" "$4" \
        "$VERIFY" "$TMP/out/vk.portable.bin" "$TMP/proof.$1.bin" "$TMP/out/public.portable.bin" "$CLAIM"
    must_reject "Go: L = $1" "$3" \
        "$TMP/groth16bls" verify --format plonk --claim-digest "$CLAIM" --proof "$TMP/proof.$1.bin"
}
check_l no-sqrt "$L_NO_SQRT" "VERIFY FAILED: .*invalid compressed coordinate: square root doesn't exist" \
    'REJECTED: BadPoint\("L"\)'
check_l off-group "$L_OFF_GROUP" "VERIFY FAILED: .*invalid point: subgroup check failed" \
    'REJECTED: BadPoint\("L"\)'
check_l generator "$L_GENERATOR" "VERIFY FAILED: .*algebraic relation does not hold" \
    'REJECTED: AlgebraicRelation'

step "negative: a verifying key that is not the pinned one"
flip "$TMP/out/vk.portable.bin" "$TMP/vk.other.bin" 100
must_reject "Rust: a key other than the pinned one" "is not the pinned key" \
    "$VERIFY" "$TMP/vk.other.bin" "$TMP/out/proof.portable.bin" "$TMP/out/public.portable.bin" "$CLAIM"

if [ -n "${KEEP_DIR:-}" ]; then
    mkdir -p "$KEEP_DIR"
    cp "$TMP/out"/*.portable.bin "$TMP/public.other.bin" "$TMP/proof.tampered.bin" "$KEEP_DIR/"
    echo "kept the proof files in $KEEP_DIR"
fi

printf '\n\033[32m=== PLONK PIPELINE E2E PASS: Filecoin parameters -> pinned key -> real seal -> Go + Rust verify (accept + reject) ===\033[0m\n'
