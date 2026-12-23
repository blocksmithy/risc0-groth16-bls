#!/usr/bin/env python3
"""Convert a RISC0 transcript trace (TR_COMMIT/TR_ELEM/TR_EXT/TR_BITS lines from the armed
ReadIOP instrumentation) into go/stark/testdata/transcript_real.json, for the in-circuit
Transcript driver replay test. Digests print little-endian; elems/ext are canonical u32."""
import os, re, json, sys

LOG = sys.argv[1] if len(sys.argv) > 1 else "/tmp/transcript.log"
OUT = os.path.join(os.path.dirname(__file__), "..", "..", "go", "stark", "testdata", "transcript_real.json")

# BabyBear field elements are dumped (via to_u32_words) in MONTGOMERY form (self.0). The actual
# challenge value the verifier uses is the canonical form; decode it: canonical = m * R^-1 mod p,
# R = 2^32 mod p. (random_bits returns a plain u32, not a field elem, so it is NOT decoded.)
PBB = 2013265921
R = (1 << 32) % PBB
RINV = pow(R, -1, PBB)
def decode(m):
    return str(int(m) * RINV % PBB)

commits, elems, ext, bits = [], [], [], []
for line in open(LOG, encoding="utf-8", errors="replace"):
    if "TR_COMMIT" in line:
        h = re.search(r"[0-9a-fA-F]{64}", line).group(0)
        commits.append(str(int.from_bytes(bytes.fromhex(h), "little")))
    elif "TR_ELEM" in line:
        v = re.search(r"TR_ELEM \[(\d+)\]", line).group(1)
        elems.append(decode(v))
    elif "TR_EXT" in line:
        vs = re.search(r"TR_EXT \[([\d, ]+)\]", line).group(1)
        ext.append([decode(x.strip()) for x in vs.split(",")])
    elif "TR_BITS" in line:
        m = re.search(r"TR_BITS (\d+) (\d+)", line)
        bits.append({"n": int(m.group(1)), "v": m.group(2)})

assert len(commits) == 12, len(commits)
assert len(elems) == 20, len(elems)
assert len(ext) == 6, len(ext)
assert len(bits) == 50, len(bits)
assert all(b["n"] == 20 for b in bits)

ref = {"commits": commits, "elems": elems, "ext": ext, "bits": [b["v"] for b in bits], "bits_n": 20}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
json.dump(ref, open(OUT, "w"), indent=0)
print(f"wrote {OUT}: 12 commits, 20 elems, 6 ext, 50 bits")
