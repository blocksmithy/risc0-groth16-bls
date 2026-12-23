#!/usr/bin/env python3
"""Convert the DEEP-ALI validity trace (VV_* lines from the armed verify_validity instrumentation)
into go/stark/testdata/deep_real.json, for the in-circuit eval_u / poly_ext / check KATs.

All ext/base elements are dumped via to_u32_words in MONTGOMERY form (self.0); decode to canonical
(m·R⁻¹ mod p, R = 2³² mod p), exactly as for the transcript TR_ values. Cross-checks that VV_POLYMIX
and VV_Z equal transcript ext[0]/ext[1] of the SAME run (else the fixtures are from different runs)."""
import os, re, json, sys

LOG = sys.argv[1] if len(sys.argv) > 1 else "/tmp/deep_run.log"
HERE = os.path.dirname(__file__)
OUT = os.path.join(HERE, "..", "..", "go", "stark", "testdata", "deep_real.json")
TRANSCRIPT = os.path.join(HERE, "..", "..", "go", "stark", "testdata", "transcript_real.json")

PBB = 2013265921
R = (1 << 32) % PBB
RINV = pow(R, -1, PBB)
def dec(m):
    return str(int(m) * RINV % PBB)

def ext(line, tag):
    vs = re.search(tag + r" \[(\d+), (\d+), (\d+), (\d+)\]", line)
    return [dec(vs.group(i)) for i in range(1, 5)]

eval_u = {}
result = check = poly_mix = z = back_one = None
for line in open(LOG, encoding="utf-8", errors="replace"):
    if "VV_EVALU" in line:
        m = re.search(r"VV_EVALU (\d+) \[(\d+), (\d+), (\d+), (\d+)\]", line)
        eval_u[int(m.group(1))] = [dec(m.group(i)) for i in range(2, 6)]
    elif "VV_RESULT" in line:
        result = ext(line, "VV_RESULT")
    elif "VV_CHECK" in line:
        check = ext(line, "VV_CHECK")
    elif "VV_POLYMIX" in line:
        poly_mix = ext(line, "VV_POLYMIX")
    elif "VV_Z" in line:
        z = ext(line, "VV_Z")
    elif "VV_BACKONE" in line:
        back_one = dec(re.search(r"VV_BACKONE \[(\d+)\]", line).group(1))

assert len(eval_u) == 643, len(eval_u)
assert result and check and poly_mix and z and back_one
eval_u_list = [eval_u[i] for i in range(643)]

# Cross-check: poly_mix/z must equal transcript ext[0]/ext[1] of the same run.
if os.path.exists(TRANSCRIPT):
    tr = json.load(open(TRANSCRIPT))
    assert tr["ext"][0] == poly_mix, ("poly_mix != transcript ext[0]", poly_mix, tr["ext"][0])
    assert tr["ext"][1] == z, ("z != transcript ext[1]", z, tr["ext"][1])
    print("cross-check OK: poly_mix==ext[0], z==ext[1]")

ref = {"poly_mix": poly_mix, "z": z, "back_one": back_one,
       "eval_u": eval_u_list, "result": result, "check": check}
json.dump(ref, open(OUT, "w"), indent=0)
print(f"wrote {OUT}: eval_u[643], result, check, back_one={back_one}")
