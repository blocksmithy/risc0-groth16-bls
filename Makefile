# Makefile - keep these green at all times.
# The Go module lives under ./go; targets cd there. GOTOOLCHAIN=auto picks Go 1.25.7 for gnark.

GO      := GOTOOLCHAIN=auto go
GODIR   := go

.PHONY: build lint test test-negative kat kat-regen deep-tables diff verify-constants constraints-report prove-e2e groth16bls groth16bls-gpu install-groth16bls all

# Install prefix for the groth16bls prover binary (RISC0's shrink_wrap_bls finds it on $PATH).
PREFIX  ?= $(HOME)/.local/bin

# Path to the risc0 clone holding the armed fixture-dump test (override with RISC0_CLONE=...):
# a checkout of fork commit 06ebab74a62b2b460b51b4a6d7d726755dfc6b4f of
# https://github.com/blocksmithy/risc0, i.e. 880a2609aaa2bf222ddf08cdb411be68c5821ed9 (risc0 v3.2.0 + the
# BLS additions; untagged) plus the fixture-dump instrumentation only. The fork's later commits up to
# 4bd99aefa17cae1fa5e3a099123a2f7e11ecfca8 (tag v3.2.0-bls.1) leave risc0/circuit, risc0/zkp and
# control_id.rs unchanged.
RISC0_CLONE ?= ../risc0-poseidon-bls-3.2.0-dump
# cargo builds the clone's tests here, never inside the clone (other checkouts read it and must stay clean).
RISC0_TARGET := $(abspath target/risc0-fork)

all: verify-constants build lint test ## default sanity sweep

build: ## go build ./...
	cd $(GODIR) && $(GO) build ./...

lint: ## go vet (+ golangci-lint if installed)
	cd $(GODIR) && $(GO) vet ./...
	@command -v golangci-lint >/dev/null 2>&1 && (cd $(GODIR) && golangci-lint run) \
		|| echo "note: golangci-lint not installed - vet only"

test: ## unit + circuit solver tests
	cd $(GODIR) && $(GO) test ./... -count=1

test-negative: ## single-mutation rejection suite
	cd $(GODIR) && $(GO) test ./... -run 'Reject|Tamper|Canonical|Negative' -count=1 -v

kat: ## known-answer tests vs pinned RISC0 reference values / real openings
	cd $(GODIR) && $(GO) test ./... -run 'GoldenVector|AgainstRisc0|RealOpening|Sequence|HashElemSlice|HashPair' -count=1 -v

kat-regen: ## ATOMICALLY regenerate seal.bin + all *_real.json from ONE armed RISC0 run
	@echo ">> dumping fresh seal + trace from the armed identity_bls fixture test..."
	cd $(RISC0_CLONE) && RUST_LOG=error RISC0_BLS_FIXTURE_DIR=$(abspath testdata/identity_bls) \
		CARGO_TARGET_DIR=$(RISC0_TARGET) cargo test --locked -p risc0-zkvm --features prove,fixture-dump \
		dump_identity_bls_fixture -- --nocapture > /tmp/kat_regen.log 2>&1
	@grep -q 'test result: ok' /tmp/kat_regen.log || (echo "fixture dump FAILED - see /tmp/kat_regen.log" && exit 1)
	@! grep -q 'set RISC0_BLS_FIXTURE_DIR' /tmp/kat_regen.log || (echo "fixture dump did NOT write seal.bin (RISC0_BLS_FIXTURE_DIR not seen) - see /tmp/kat_regen.log" && exit 1)
	python3 prototype/transcript/convert_transcript.py /tmp/kat_regen.log
	python3 prototype/merkle/convert_real_dump.py /tmp/kat_regen.log
	cd $(GODIR) && $(GO) run ./cmd/genfri /tmp/kat_regen.log
	python3 prototype/deep/convert_deep.py /tmp/kat_regen.log
	cd $(GODIR) && $(GO) test ./stark/ -run 'Real|FixtureConsistency' -count=1
	@echo ">> all *_real.json regenerated from one seal; TestFixtureConsistency green"

deep-tables: ## regenerate the STATIC DEEP-ALI tables (taps.json + polyext_def.json) from the risc0 circuit
	@echo ">> dumping recursion taps + poly_ext DEF (changes only with the circuit version)..."
	cd $(RISC0_CLONE) && POLYEXT_DUMP_DIR=$(abspath $(GODIR)/stark/testdata) \
		CARGO_TARGET_DIR=$(RISC0_TARGET) cargo test --locked -p risc0-circuit-recursion dump_polyext_and_taps -- --nocapture > /tmp/deep_tables.log 2>&1
	@grep -q 'test result: ok' /tmp/deep_tables.log || (echo "table dump FAILED - see /tmp/deep_tables.log" && exit 1)
	@! grep -q 'set POLYEXT_DUMP_DIR' /tmp/deep_tables.log || (echo "table dump did NOT write (POLYEXT_DUMP_DIR not seen) - see /tmp/deep_tables.log" && exit 1)
	cd $(GODIR) && $(GO) test ./stark/ -run 'EvalU|PolyExt|ComputeCheck|FriEvalTaps' -count=1
	@echo ">> taps.json + polyext_def.json regenerated; DEEP-ALI KATs green"

verify-constants: ## re-extract constants from the pinned reference and diff
	RISC0_CLONE=$(RISC0_CLONE) RISC0_TARGET=$(RISC0_TARGET) ./tools/verify_constants.sh

constraints-report: ## regenerate constraints.txt (per-gadget R1CS counts); diff must be explained
	cd $(GODIR) && $(GO) run ./cmd/constraints > ../constraints.txt
	@echo "wrote constraints.txt - review the diff"

circuit-id: ## print the frozen-circuit fingerprint (sha256 of the R1CS the ceremony keys) as JSON
	cd $(GODIR) && $(GO) run ./cmd/groth16bls circuit-id

circuit-freeze-check: ## fail if the production circuit drifted from the pinned circuit_id.json (pre-ceremony guard)
	cd $(GODIR) && $(GO) run ./cmd/groth16bls circuit-id --check ../circuit_id.json

# --- not yet implemented (gated on the STARK driver / full circuit) ---

diff: ## differential vs the pinned RISC0 Rust verifier - PARTIAL
	@echo ">> partial differential: single-mutation seals RISC0 rejects must be rejected in-circuit"
	cd $(GODIR) && $(GO) test ./... -run 'Reject|Tamper|Malformed|WrongPo2|WrongClaim|RejectsNonCanonical' -count=1 -v
	@echo ">> NOTE: this is the negative half of the differential (reject-set agreement)."
	@echo ">> TODO (release blocker, charter §8): a full corpus run through BOTH the pinned RISC0"
	@echo ">> Rust verify_integrity AND this circuit, asserting accept/reject matches on every input."
	@echo ">> Needs a Go<->Rust harness that feeds mutated seal.bin files to the risc0 verifier."

prove-e2e: ## full compile -> setup -> prove -> verify the real seal Groth16 proof (release gate)
	cd $(GODIR) && $(GO) run ./cmd/provee2e   # NQ=50 (full); setup is the INSECURE dev setup - production uses the ceremony

pipeline-e2e: ## cross-language gate: real seal -> groth16bls(dev) -> native Rust verify (accept + tamper-reject)
	./tools/pipeline_e2e.sh

groth16bls: ## build the CPU BLS Groth16 prover binary (RISC0's shrink_wrap_bls backend)
	cd $(GODIR) && $(GO) build -o groth16bls ./cmd/groth16bls

groth16bls-gpu: ## build the GPU (ICICLE) BLS Groth16 prover; needs CGO + the ICICLE CUDA libs + an NVIDIA GPU
	cd $(GODIR) && CGO_ENABLED=1 $(GO) build -tags icicle -o groth16bls-gpu ./cmd/groth16bls

install-groth16bls: groth16bls ## install the CPU prover to $(PREFIX) (set PREFIX or RISC0_GROTH16_BLS_BIN to relocate)
	install -d $(PREFIX) && install -m 0755 $(GODIR)/groth16bls $(PREFIX)/groth16bls

ceremony: ## build the MPC trusted-setup tool (phase-1/2; produces ceremony keys)
	cd $(GODIR) && $(GO) build -o ../bin/ceremony ./cmd/ceremony
	@echo "built bin/ceremony - run './bin/ceremony verify-circuit'"
