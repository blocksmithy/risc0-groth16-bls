#!/usr/bin/env python3
"""Generate a Merkle opening reference (go/stark/testdata/merkle_ref.json) using the
validated poseidon_bls hash, to test the in-circuit MerkleVerify. Mirrors risc0
verify/merkle.rs conventions: leaf = hash_elem_slice(col_size elems), tree folds bottom-up
via hash_pair, verify checks leaf-up against the top row (top_size = 2^top_layer)."""
import ast, os, re, json

HERE = os.path.dirname(os.path.abspath(__file__))
SAGE = os.path.join(HERE, "..", "poseidon_bls", "reference_x5_255_3.sage")
OUT = os.path.join(HERE, "..", "..", "go", "stark", "testdata", "merkle_ref.json")

src = open(SAGE).read()
PRIME = int(re.search(r"prime = (0x[0-9a-fA-F]+)", src).group(1), 16)
P_BB = 2013265921
t, R_F, R_P = 3, 8, 57
rc = [int(x, 16) for x in ast.literal_eval(re.search(r"round_constants = (\[[^\]]*\])", src).group(1))]
MDS = [[int(x, 16) for x in row] for row in ast.literal_eval(re.search(r"MDS_matrix = (\[\[.*?\]\])", src, re.S).group(1))]

def sbox(x): x2 = x*x % PRIME; x4 = x2*x2 % PRIME; return x4*x % PRIME
def mm(s): return [sum(MDS[i][j]*s[j] for j in range(t)) % PRIME for i in range(t)]
def perm(s):
    s = list(s); c = 0; h = R_F // 2
    for _ in range(h):
        s = [(s[i]+rc[c+i]) % PRIME for i in range(t)]; c += t; s = [sbox(x) for x in s]; s = mm(s)
    for _ in range(R_P):
        s = [(s[i]+rc[c+i]) % PRIME for i in range(t)]; c += t; s[0] = sbox(s[0]); s = mm(s)
    for _ in range(h):
        s = [(s[i]+rc[c+i]) % PRIME for i in range(t)]; c += t; s = [sbox(x) for x in s]; s = mm(s)
    return s

def hash_pair(a, b): return perm([0, a, b])[0]

def hash_elem_slice(elems):
    cells = [0, 0, 0]; mul = 1; idx = 1; count = 0
    for val in elems:
        cells[idx] = (cells[idx] + mul*val) % PRIME
        mul = (mul * P_BB) % PRIME
        count += 1
        if count == 8:
            mul = 1; count = 0; idx += 1
        if idx == 3:
            cells = perm(cells); cells[1] = 0; cells[2] = 0; idx = 1
    if idx != 1 or count != 0:
        cells = perm(cells)
    return cells[0]

ROW_SIZE = 1024
NBITS = 10
COL_SIZE = 4
TOP_SIZE = 32
FOLD = NBITS - 5  # log2(ROW_SIZE) - log2(TOP_SIZE) = 5

leaves = [[(i*COL_SIZE + j) % P_BB for j in range(COL_SIZE)] for i in range(ROW_SIZE)]
level = [hash_elem_slice(leaf) for leaf in leaves]

POS = 0b1101010101  # 853

# Collect the sibling path bottom-up to the top row, exactly as verify() consumes it.
siblings = []
i = POS
for _ in range(FOLD):
    siblings.append(level[i ^ 1])
    i //= 2
    level = [hash_pair(level[2*j], level[2*j+1]) for j in range(len(level)//2)]
top_row = level
assert len(top_row) == TOP_SIZE
assert i == POS >> FOLD  # top index

# Sanity: reproduce the verify recurrence here and check it lands on top_row[i].
cur = hash_elem_slice(leaves[POS])
j = POS
for k in range(FOLD):
    low = j & 1
    sib = siblings[k]
    j //= 2
    cur = hash_pair(sib, cur) if low == 1 else hash_pair(cur, sib)
assert cur == top_row[POS >> FOLD], "reference recurrence mismatch"

ref = {
    "nbits": NBITS,
    "col_size": COL_SIZE,
    "top_size": TOP_SIZE,
    "pos": POS,
    "leaf": [str(x) for x in leaves[POS]],
    "siblings": [str(x) for x in siblings],
    "top": [str(x) for x in top_row],
}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
json.dump(ref, open(OUT, "w"), indent=0)
print(f"wrote {OUT}: pos={POS}, fold={FOLD}, top_size={TOP_SIZE}, top_idx={POS>>FOLD}")
print(f"reference recurrence OK; cur==top[{POS>>FOLD}]={top_row[POS>>FOLD]}")
