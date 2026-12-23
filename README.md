# gbrl

<p align="center">
  <img src="assets/logo.png" alt="gbrl logo" width="160">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=for-the-badge&logo=go" alt="Go 1.26">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20WASM-brightgreen?style=for-the-badge&logo=linux" alt="Platform">
  <img src="https://img.shields.io/badge/runtime-wazero%201.12-8A2BE2?style=for-the-badge" alt="Wazero">
  <img src="https://img.shields.io/badge/license-MIT-blue?style=for-the-badge" alt="License">
</p>

**gbrl** (General Binary Restractor & Logger) is a behavioral analysis engine built in Go. It combines a Linux `ptrace`-based sandbox for native binaries with a WASM runtime (`wazero`) that intercepts WASI system calls — enabling sandboxed execution and behavioral scoring of untrusted code.

## Modes

### Linux ptrace mode

Monitor and control native Linux binaries via `ptrace` syscall interception and `process_vm_readv` memory forensics.

```bash
make build
sudo ./run.sh /bin/python3 target_script.py
```

TUI commands:
- **`[F1]`** — Step to next syscall
- **`[F2]`** — Send SIGKILL
- **`[F3]`** — Dump memory
- **`[F4]`** — Policy configuration
- **`[Q]`**  — Quit

### WASM sandbox mode

Run WASI-compatible WebAssembly binaries through `wazero` with policy-enforced interception of `fd_write`, `path_open`, `clock_time_get`, `random_get`, and `poll_oneoff`.

```bash
go run ./cmd/gbrl-wasm path/to/module.wasm
```

## Gate Sandbox & Behavioral Scoring (`internal/gate`)

The `internal/gate` package provides a zero-side-effect probe runner, behavioral feature extractor, trust scorer, and nutrition label generator:

- **Auto-Detection & Ephemeral Sandbox (`runner.go`)** — Inspects magic bytes to route `.wasm` (`\0asm`) to `executor.GuestExecutor` and ELF (`\x7fELF`) or shebang scripts (`#!`) to `launcher` + `monitor` with Linux namespace isolation and `DefaultProbePolicy()`.
- **Behavioral Feature Extractor (`features.go`)** — Aggregates `CallRecord` events into `BehavioralFeatures` across filesystem, network, process, and entropy/timing heuristics.
- **Trust Score Engine (`scorer.go`)** — Computes a deterministic `0–100` Trust Score, letter grade (`A–F`), and verdict (`PASS` / `WARN` / `BLOCK`) using weighted risk deductions and YAML-configurable threshold profiles (`configs/default_policy.yaml`).
- **Nutrition Label (`label.go`)** — Generates a structured `NutritionLabel` (header with SHA-256 and timings, trust summary, Nutrition Facts capability table, and optional declared-vs-observed manifest diff).

## Architecture

- **`internal/gate`** — Plugin auto-detection, ephemeral sandbox runner, feature extraction, trust scoring, and nutrition labels
- **`internal/launcher`** — Spawns child processes under `ptrace` with optional namespace isolation
- **`internal/monitor`** — `ptrace` event loop for syscall entry/exit, policy evaluation, and memory forensics
- **`internal/memory`** — Tracee memory access via `process_vm_readv` and memory dumps
- **`internal/policy`** — YAML-defined security policy, blocked-syscall maps, path prefix trie, and trust score threshold profiles
- **`internal/heuristic`** — Shannon entropy-based ransomware detection with per-FD tracking
- **`internal/executor`** — WASM guest lifecycle using `wazero` with custom WASI function overrides
- **`internal/interceptor`** — Syscall interception interface for WASI hooks and normalized `CallRecord` telemetry
- **`internal/telemetry`** — Lock-free ring buffer for event logging and async CSV writer
