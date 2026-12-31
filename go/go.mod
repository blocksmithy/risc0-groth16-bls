// The module path is part of the circuit fingerprint. gnark derives hint
// identifiers from the Go package path and serializes them into the constraint
// system, so renaming the module changes ccs_sha256 in circuit_id.json and
// scs_sha256 in plonkbls/key.json, and a constraint system serialized under the
// old path no longer solves. The constraints stay the same, and so does the
// pinned PLONK verifying key.
module github.com/blocksmithy/risc0-groth16-bls/go

go 1.26.8

toolchain go1.27.4

require (
	github.com/consensys/gnark v0.16.5
	github.com/consensys/gnark-crypto v0.22.1-0.20261109214502-1b28c4e97311
	github.com/rs/zerolog v1.35.1
)

require (
	github.com/bits-and-blooms/bitset v1.25.0 // indirect
	github.com/blang/semver/v4 v4.0.0 // indirect
	github.com/fxamacker/cbor/v2 v2.9.2 // indirect
	github.com/google/pprof v0.0.0-20260802141513-ef3492d7dac3 // indirect
	github.com/ingonyama-zk/icicle-gnark/v3 v3.2.2 // indirect
	github.com/mattn/go-colorable v0.1.15 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ronanh/intcomp v1.1.1 // indirect
	github.com/stretchr/testify v1.12.1 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.57.0 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
)
