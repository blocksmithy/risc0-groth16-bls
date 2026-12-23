# Makefile - keep these green at all times.
# The Go module lives under ./go; targets cd there. GOTOOLCHAIN=auto picks Go 1.25.7 for gnark.

GO      := GOTOOLCHAIN=auto go
GODIR   := go

.PHONY: build lint test test-negative kat kat-regen deep-tables diff diff-risc0 diff-plonk diff-mutants verify-constants constraints-report prove-e2e groth16bls groth16bls-gpu install-groth16bls all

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

# Differential harness work directory (corpus + verdicts; every `make diff` builds it anew).
DIFF_DIR ?= build/diffharness
# The fork the RISC0 oracle verifies with: rust/risc0-seal-oracle depends on it by a fixed relative path
# (Cargo has no variables), so this is not configurable. A plain checkout of the fork without the dump
# code; the oracle reads its sources and builds into rust/risc0-seal-oracle/target, never into the clone.
ORACLE_CLONE := ../risc0-poseidon-bls-3.2.0-ref
# Extra valid seals for the differential (Phase 3; tools/gen_extra_seals.sh), used if present.
EXTRA_SEALS := testdata/identity_bls/extra/extra.json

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

diff: ## accept/reject differential (DIFFERENTIAL_HARNESS.md): corpus -> circuit oracle -> RISC0 oracle -> differ
	rm -rf $(DIFF_DIR) && mkdir -p $(DIFF_DIR)
	cd $(GODIR) && $(GO) run ./cmd/diffharness gen -seal $(abspath testdata/identity_bls/seal.bin) \
		$(if $(wildcard $(EXTRA_SEALS)),-extra $(abspath $(EXTRA_SEALS))) -out $(abspath $(DIFF_DIR))/corpus
	cd $(GODIR) && $(GO) run ./cmd/diffharness circuit -corpus $(abspath $(DIFF_DIR))/corpus -out $(abspath $(DIFF_DIR))/circuit.json
	@if [ -d "$(ORACLE_CLONE)/risc0/zkvm" ]; then \
		$(MAKE) --no-print-directory diff-risc0 && \
		cd $(GODIR) && $(GO) run ./cmd/diffharness diff -corpus $(abspath $(DIFF_DIR))/corpus \
			-circuit $(abspath $(DIFF_DIR))/circuit.json -risc0 $(abspath $(DIFF_DIR))/risc0.json; \
	else \
		echo ">> ORACLE_CLONE ($(ORACLE_CLONE)) not found: Phase 1 only, circuit vs PREDICTED RISC0 verdicts"; \
		cd $(GODIR) && $(GO) run ./cmd/diffharness diff -corpus $(abspath $(DIFF_DIR))/corpus \
			-circuit $(abspath $(DIFF_DIR))/circuit.json; \
	fi

diff-risc0: ## RISC0 oracle over $(DIFF_DIR)/corpus (builds rust/risc0-seal-oracle; only the harness builds it)
	cargo build --release --locked --manifest-path rust/risc0-seal-oracle/Cargo.toml
	RISC0_CLONE_HEAD=$$(git -C $(ORACLE_CLONE) rev-parse HEAD) \
		rust/risc0-seal-oracle/target/release/risc0-seal-oracle $(DIFF_DIR)/corpus $(DIFF_DIR)/risc0.json

diff-plonk: ## the same corpus through the PLONK constraint system, against the committed RISC0 verdicts
	rm -rf $(DIFF_DIR) && mkdir -p $(DIFF_DIR)
	cd $(GODIR) && $(GO) run ./cmd/diffharness gen -seal $(abspath testdata/identity_bls/seal.bin) \
		$(if $(wildcard $(EXTRA_SEALS)),-extra $(abspath $(EXTRA_SEALS))) -out $(abspath $(DIFF_DIR))/corpus
	cd $(GODIR) && $(GO) run ./cmd/diffharness circuit -format plonk -corpus $(abspath $(DIFF_DIR))/corpus \
		-out $(abspath $(DIFF_DIR))/circuit_plonk.json
	cd $(GODIR) && $(GO) run ./cmd/diffharness diff -corpus $(abspath $(DIFF_DIR))/corpus \
		-circuit $(abspath $(DIFF_DIR))/circuit_plonk.json -risc0 $(abspath testdata/diffharness/risc0_250.json)

diff-mutants: ## mutation testing of the differential: each circuit mutant must have its expected outcome (~4 min each; after `make diff`)
	@[ -f $(DIFF_DIR)/risc0.json ] || (echo "no $(DIFF_DIR)/risc0.json: run make diff with the fork clone first" && exit 1)
	cd $(GODIR) && $(GO) run ./cmd/diffmutants -corpus $(abspath $(DIFF_DIR))/corpus -risc0 $(abspath $(DIFF_DIR))/risc0.json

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
