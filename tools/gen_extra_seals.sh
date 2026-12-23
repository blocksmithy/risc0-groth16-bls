#!/usr/bin/env bash
# Generate extra identity_bls seals for the differential harness (DIFFERENTIAL_HARNESS.md, Phase 3).
#
# Every run of the fork's dump_identity_bls_fixture test (risc0 v3.2.0 plus the dump code) proves the same guest
# (BUSY_LOOP: lift, join, identity_bls) from scratch. The proofs are randomized, so every run yields a
# new seal (new trace, query positions, openings) for the same claim. The test itself verifies each
# receipt with RISC0 before writing it.
#
# Never builds in the fork clone: it exports the tracked files of the pinned commit (the clone must be
# exactly there, with no tracked changes) and builds the copy with its own cargo target dir.
#
# Usage: tools/gen_extra_seals.sh N OUTDIR      (several minutes of CPU per seal)
# Writes OUTDIR/seal_<i>.bin and OUTDIR/extra.json (file, sha256, claim digest per seal).
set -euo pipefail

N="${1:?usage: gen_extra_seals.sh N OUTDIR}"
OUT="${2:?usage: gen_extra_seals.sh N OUTDIR}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLONE="${RISC0_CLONE:-$REPO/../risc0-poseidon-bls-3.2.0-dump}"
TAG_COMMIT=06ebab74a62b2b460b51b4a6d7d726755dfc6b4f # 880a2609aaa2bf222ddf08cdb411be68c5821ed9 + dump code, both untagged (v3.2.0-bls.1 names 4bd99aef)
WORK="${WORK:-$(mktemp -d)}"

head="$(git -C "$CLONE" rev-parse HEAD)"
if [ "$head" != "$TAG_COMMIT" ]; then
	echo "fork clone $CLONE is at $head, expected $TAG_COMMIT" >&2
	exit 1
fi
if [ -n "$(git -C "$CLONE" status --porcelain --untracked-files=no)" ]; then
	echo "fork clone $CLONE has local changes to tracked files" >&2
	exit 1
fi

echo ">> copying the tracked files of $CLONE (at $TAG_COMMIT) to $WORK/risc0"
rm -rf "$WORK/risc0"
mkdir -p "$WORK/risc0"
git -C "$CLONE" archive "$TAG_COMMIT" | tar -x -C "$WORK/risc0"
mkdir -p "$OUT"

entries=()
for i in $(seq 1 "$N"); do
	dir="$WORK/seal_$i"
	mkdir -p "$dir"
	echo ">> seal $i/$N: proving (log: $dir/run.log)"
	(cd "$WORK/risc0" && RUST_LOG=error RISC0_BLS_FIXTURE_DIR="$dir" CARGO_TARGET_DIR="$WORK/target" \
		cargo test --locked -p risc0-zkvm --features prove,fixture-dump dump_identity_bls_fixture \
		-- --nocapture) >"$dir/run.log" 2>&1
	grep -q 'test result: ok' "$dir/run.log" || { echo "seal $i: dump test failed, see $dir/run.log" >&2; exit 1; }
	[ -f "$dir/seal.bin" ] || { echo "seal $i: no seal.bin written, see $dir/run.log" >&2; exit 1; }
	claim="$(grep -m1 '^claim_digest = ' "$dir/run.log" | sed 's/^claim_digest = //')"
	[ "${#claim}" -eq 64 ] || { echo "seal $i: no claim digest in $dir/run.log" >&2; exit 1; }
	cp "$dir/seal.bin" "$OUT/seal_$i.bin"
	sha="$(sha256sum "$OUT/seal_$i.bin" | cut -d' ' -f1)"
	entries+=("    {\"file\": \"seal_$i.bin\", \"sha256\": \"$sha\", \"claim_digest\": \"$claim\"}")
	echo "   seal_$i.bin sha256 $sha claim $claim"
done

{
	echo "{"
	echo "  \"fork_commit\": \"$TAG_COMMIT\","
	echo "  \"generator\": \"tools/gen_extra_seals.sh (fork test dump_identity_bls_fixture)\","
	echo "  \"seals\": ["
	for j in "${!entries[@]}"; do
		sep=","
		[ "$j" -eq $((${#entries[@]} - 1)) ] && sep=""
		echo "${entries[$j]}$sep"
	done
	echo "  ]"
	echo "}"
} >"$OUT/extra.json"
echo ">> wrote $N seals and $OUT/extra.json"
