package diffharness

// Mutant is one deliberate weakening of the circuit: in File (relative to the go module root), the
// exact snippet Old (which must occur exactly once) is replaced by New. The mutation run
// (cmd/diffmutants) builds the circuit oracle from a mutated copy of the module, runs it over a
// corpus and checks the outcome against Killed: a killed mutant makes the differential fail; a
// surviving one does not, and Why says why that is expected.
type Mutant struct {
	Name   string
	File   string
	Old    string
	New    string
	Killed bool
	Why    string
}

// Mutants removes one check each. The expected outcomes are the measured ones (2026-12-17, 250-case
// corpus; DIFFERENTIAL_HARNESS.md "Mutation testing"); a change in any of them fails the mutation run.
var Mutants = []Mutant{
	{
		Name: "claim/control-root-binding", File: "stark/claim.go",
		Old: "\tapi.AssertIsEqual(pack(cr[0:4]), controlRootLow)\n\tapi.AssertIsEqual(pack(cr[4:8]), controlRootHigh)\n",
		New: "\t_ = cr\n", Killed: true,
		Why: "statement cases with another control root",
	},
	{
		Name: "claim/claim-digest-binding", File: "stark/claim.go",
		Old: "\tapi.AssertIsEqual(pack(cd[0:4]), claimDigestLow)\n\tapi.AssertIsEqual(pack(cd[4:8]), claimDigestHigh)\n",
		New: "\t_ = cd\n", Killed: true,
		Why: "statement cases with another claim digest",
	},
	{
		Name: "claim/code-root-binding", File: "stark/claim.go",
		Old: "\tapi.AssertIsEqual(codeRoot, controlID)\n", New: "\t_ = codeRoot\n", Killed: true,
		Why: "statement cases with another control id",
	},
	{
		Name: "claim/half-range-checks", File: "stark/claim.go",
		Old: "\t\tapi.ToBinary(lo, 16) // < 2^16\n\t\tapi.ToBinary(hi, 16) // < 2^16\n", New: "",
		Why: "survives: exploiting it needs an otherwise valid seal with a claim half >= 2^16, i.e. a " +
			"crafted proof (RISC0 rejects such halves in read_sha_halfs); guarded by " +
			"TestBindClaimRejectsLimbRebinding",
	},
	{
		Name: "merkle/root-compare", File: "stark/merkle.go",
		Old: "\tapi.AssertIsEqual(cur, sel)\n", New: "\t_, _ = cur, sel\n", Killed: true,
		Why: "changed Merkle path siblings are used by no other check",
	},
	{
		Name: "driver/po2-pin", File: "stark/driver.go",
		Old: "\tapi.AssertIsEqual(w.Globals[len(w.Globals)-1], decodeMont(18))\n", New: "",
		Why: "survives: masked by the seal parser (ValidateSeal rejects po2 != 18 before the circuit)",
	},
	{
		Name: "driver/deep-ali-validity", File: "stark/driver.go",
		Old: "\tf.E4AssertEq(check, result)\n", New: "\t_, _ = check, result\n",
		Why: "survives: a near-miss seal breaks a Merkle opening or the transcript first; killing it " +
			"needs a seal whose trace violates the constraints but is otherwise consistent (a crafted proof)",
	},
	{
		Name: "fri/goal-consistency", File: "stark/fri.go",
		Old: "\t\tf.E4AssertEq(muxE4(f, bits[gb:gb+4], dataExt), goal)\n", New: "",
		Why: "survives: changed FRI leaves break their Merkle opening first; needs a crafted proof",
	},
	{
		Name: "fri/final-layer", File: "stark/fri.go",
		Old: "\tf.E4AssertEq(PolyEvalBase(f, polyBuf, xBase), goal)\n", New: "\t_, _, _ = polyBuf, xBase, goal\n",
		Why: "survives: changed final coefficients change the transcript (query positions) first; " +
			"needs a crafted proof",
	},
	{
		Name: "babybear/canonical-predicate", File: "field/babybear/babybear.go",
		Old: "\te.api.AssertIsEqual(e.api.Mul(t, low27), 0) // excludes exactly v >= p\n", New: "\t_, _ = t, low27\n",
		Why: "survives: masked by the seal parser (encoding twins are rejected before the circuit); " +
			"the in-circuit check is defence in depth (TestCanonical*)",
	},
	{
		Name: "sponge/divmod-remainder-range", File: "hash/poseidon_bls/sponge.go",
		Old: "\tapi.AssertIsLessOrEqual(r, new(big.Int).Sub(babyBearModulus, big.NewInt(1)))\n", New: "",
		Why: "survives: only a dishonest hint (remainder + p) exploits it; the honest solver never does " +
			"(R1CS audit domain)",
	},
	{
		Name: "transcript/skip-check-root-commit", File: "stark/driver.go",
		Old: "\ttr.Commit(api, MerkleRoot(api, w.CheckTop))\n", New: "\t_ = MerkleRoot(api, w.CheckTop)\n", Killed: true,
		Why: "every later challenge diverges from RISC0's, so the valid seal is rejected (completeness)",
	},
}
