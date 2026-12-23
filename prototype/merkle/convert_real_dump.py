#!/usr/bin/env python3
"""Convert the real RISC0 Merkle opening dumped by verify/merkle.rs (tracing DUMP_* lines)
into go/stark/testdata/merkle_real.json. Digests are printed by Digest's Display as hex of
the little-endian field repr, so the Fr value = int.from_bytes(hex, 'little')."""
import os, re, json, sys

LOG = sys.argv[1] if len(sys.argv) > 1 else "/tmp/merkle_dump.log"
OUT = os.path.join(os.path.dirname(__file__), "..", "..", "go", "stark", "testdata", "merkle_real.json")

def fr(line):
    # Extract the 64-hex-char digest, ignoring any ANSI color codes / surrounding text.
    h = re.search(r"([0-9a-fA-F]{64})", line).group(1)
    return str(int.from_bytes(bytes.fromhex(h), "little"))

row_size = top_size = idx = None
leaf_hash = present = root = None
sibs, top = [], []
for line in open(LOG):
    if "DUMP_MERKLE" in line:
        m = re.search(r"row_size=(\d+) top_size=(\d+) idx=(\d+)", line)
        row_size, top_size, idx = int(m[1]), int(m[2]), int(m[3])
    elif "DUMP_LEAFHASH" in line:
        leaf_hash = fr(line)
    elif "DUMP_SIB" in line:
        sibs.append(fr(line))
    elif "DUMP_TOP" in line:
        top.append(fr(line))
    elif "DUMP_ROOT" in line:
        root = fr(line)
    elif "DUMP_PRESENT" in line:
        present = fr(line)

assert row_size and leaf_hash and present and len(top) == top_size, (row_size, top_size, len(top))
nbits = row_size.bit_length() - 1
assert (1 << nbits) == row_size
fold = nbits - (top_size.bit_length() - 1)
assert len(sibs) == fold, (len(sibs), fold)

ref = {"row_size": row_size, "top_size": top_size, "nbits": nbits, "idx": idx,
       "leaf_hash": leaf_hash, "siblings": sibs, "top": top, "present": present, "root": root}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
json.dump(ref, open(OUT, "w"), indent=0)
print(f"wrote {OUT}: row_size={row_size} (nbits={nbits}), top_size={top_size}, "
      f"idx={idx}, fold={fold}, top_idx={idx >> fold}")
