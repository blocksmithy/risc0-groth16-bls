# Makefile - keep these green at all times.
# The Go module lives under ./go; targets cd there. go/go.mod asks for go 1.26.8 with toolchain go1.27.4;
# GOTOOLCHAIN=auto fetches that toolchain when the installed Go is older.

GO      := GOTOOLCHAIN=auto go
GODIR   := go

.PHONY: all build lint test test-negative kat kat-regen deep-tables diff verify-constants constraints-report \
	circuit-id circuit-freeze-check prove-e2e pipeline-e2e pipeline-e2e-plonk groth16bls groth16bls-gpu \
	install-groth16bls ceremony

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
# Logs of the fixture and table dumps, inside the ignored target/ directory of this checkout.
LOGDIR := $(abspath target/logs)
KAT_LOG := $(LOGDIR)/kat_regen.log
DEEP_LOG := $(LOGDIR)/deep_tables.log

all: verify-constants build lint test ## default sanity sweep

build: ## go build ./...
	cd $(GODIR) && $(GO) build ./...

lint: ## go vet (+ golangci-lint if installed)
	cd $(GODIR) && $(GO) vet ./...
	@if command -v golangci-lint >/dev/null 2>&1; then cd $(GODIR) && golangci-lint run; \
		else echo "note: golangci-lint not installed - vet only"; fi

test: ## unit + circuit solver tests
	cd $(GODIR) && $(GO) test ./... -count=1

test-negative: ## single-mutation rejection suite
	cd $(GODIR) && $(GO) test ./... -run 'Reject|Tamper|Canonical|Negative' -count=1 -v

kat: ## known-answer tests vs pinned RISC0 reference values / real openings
	cd $(GODIR) && $(GO) test ./... -run 'GoldenVector|AgainstRisc0|RealOpening|Sequence|HashElemSlice|HashPair' -count=1 -v

kat-regen: ## ATOMICALLY regenerate seal.bin + all *_real.json from ONE armed RISC0 run
	@echo ">> dumping fresh seal + trace from the armed identity_bls fixture test..."
	mkdir -p $(LOGDIR)
	cd $(RISC0_CLONE) && RUST_LOG=error RISC0_BLS_FIXTURE_DIR=$(abspath testdata/identity_bls) \
		CARGO_TARGET_DIR=$(RISC0_TARGET) cargo test --locked -p risc0-zkvm --features prove,fixture-dump \
		dump_identity_bls_fixture -- --nocapture > $(KAT_LOG) 2>&1
	@grep -q 'test result: ok' $(KAT_LOG) || (echo "fixture dump FAILED - see $(KAT_LOG)" && exit 1)
	@! grep -q 'set RISC0_BLS_FIXTURE_DIR' $(KAT_LOG) || (echo "fixture dump did NOT write seal.bin (RISC0_BLS_FIXTURE_DIR not seen) - see $(KAT_LOG)" && exit 1)
	python3 prototype/transcript/convert_transcript.py $(KAT_LOG)
	python3 prototype/merkle/convert_real_dump.py $(KAT_LOG)
	cd $(GODIR) && $(GO) run ./cmd/genfri $(KAT_LOG)
	python3 prototype/deep/convert_deep.py $(KAT_LOG)
	cd $(GODIR) && $(GO) test ./stark/ -run 'Real|FixtureConsistency' -count=1
	@echo ">> all *_real.json regenerated from one seal; TestFixtureConsistency green"

deep-tables: ## regenerate the STATIC DEEP-ALI tables (taps.json + polyext_def.json) from the risc0 circuit
	@echo ">> dumping recursion taps + poly_ext DEF (changes only with the circuit version)..."
	mkdir -p $(LOGDIR)
	cd $(RISC0_CLONE) && POLYEXT_DUMP_DIR=$(abspath $(GODIR)/stark/testdata) \
		CARGO_TARGET_DIR=$(RISC0_TARGET) cargo test --locked -p risc0-circuit-recursion dump_polyext_and_taps -- --nocapture > $(DEEP_LOG) 2>&1
	@grep -q 'test result: ok' $(DEEP_LOG) || (echo "table dump FAILED - see $(DEEP_LOG)" && exit 1)
	@! grep -q 'set POLYEXT_DUMP_DIR' $(DEEP_LOG) || (echo "table dump did NOT write (POLYEXT_DUMP_DIR not seen) - see $(DEEP_LOG)" && exit 1)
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

diff: ## single-mutation seals that the RISC0 verifier rejects must be rejected in-circuit
	cd $(GODIR) && $(GO) test ./... -run 'Reject|Tamper|Malformed|WrongPo2|WrongClaim|RejectsNonCanonical' -count=1 -v
	@echo ">> The full accept/reject comparison with the RISC0 verifier (verify_integrity at fork tag"
	@echo ">> v3.2.0-bls.1) runs a corpus of 250 valid and mutated seals through both, for the R1CS and"
	@echo ">> the PLONK constraint system: branch differential-harness-small-circuit, make diff / make diff-plonk."

prove-e2e: ## full compile -> setup -> prove -> verify the real seal Groth16 proof (release gate)
	cd $(GODIR) && $(GO) run ./cmd/provee2e   # all 50 queries; the setup is the INSECURE dev setup, a production Groth16 key needs a ceremony

pipeline-e2e: ## cross-language gate: real seal -> groth16bls(dev) -> native Rust verify (accept + tamper-reject)
	./tools/pipeline_e2e.sh

pipeline-e2e-plonk: ## PLONK gate with the production key: COMMONS=phase-1 file -> pinned key -> real seal -> Go + Rust verify
	@test -n "$(COMMONS)" || { echo "set COMMONS to the sealed Filecoin phase-1 file (commons.bin, power 23)"; exit 1; }
	./tools/pipeline_e2e_plonk.sh "$(COMMONS)"

groth16bls: ## build the CPU BLS Groth16 prover binary (RISC0's shrink_wrap_bls backend)
	cd $(GODIR) && $(GO) build -o groth16bls ./cmd/groth16bls

groth16bls-gpu: ## build the GPU (ICICLE) BLS Groth16 prover; needs CGO + the ICICLE CUDA libs + an NVIDIA GPU
	cd $(GODIR) && CGO_ENABLED=1 $(GO) build -tags icicle -o groth16bls-gpu ./cmd/groth16bls

install-groth16bls: groth16bls ## install the CPU prover to $(PREFIX) (set PREFIX or RISC0_GROTH16_BLS_BIN to relocate)
	install -d $(PREFIX) && install -m 0755 $(GODIR)/groth16bls $(PREFIX)/groth16bls

ceremony: ## build the MPC trusted-setup tool (phase-1/2; produces ceremony keys)
	cd $(GODIR) && $(GO) build -o ../bin/ceremony ./cmd/ceremony
	@echo "built bin/ceremony - run './bin/ceremony verify-circuit'"
