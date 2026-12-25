# gbrl

<p align="center">
  <img src="assets/gbrl-logo.svg" alt="gbrl — Restraining Wings logo" width="160">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=for-the-badge&logo=go" alt="Go 1.26">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20WASM-brightgreen?style=for-the-badge&logo=linux" alt="Platform">
  <img src="https://img.shields.io/badge/runtime-wazero%201.12-8A2BE2?style=for-the-badge" alt="Wazero">
  <img src="https://img.shields.io/badge/license-MIT-blue?style=for-the-badge" alt="License">
</p>

**gbrl** (*General Binary Restractor & Logger*) is a behavioral security gate and syscall sandbox written in Go. Before you trust or install an unknown plugin, script, ELF binary, or WebAssembly module, `gbrl` executes it in an ephemeral sandbox, intercepts its system calls, scores its runtime behavior (`0–100`), and outputs a **Behavioral Nutrition Label** with a deterministic `PASS` / `WARN` / `BLOCK` verdict.

---

## Core Focus

1. **Pre-execution Behavioral Gate (`gbrl-gate`)** — Auto-detects `.wasm` (`\0asm`), native ELF (`\x7fELF`), and shebang (`#!`) targets; runs them in a zero-side-effect probe sandbox; extracts filesystem, network, process, and entropy features; and gates installation or CI workflows via deterministic exit codes.
2. **Dual-Runtime Interception** — Sandboxes WASI WebAssembly modules in-process via [`wazero`](https://github.com/tetratelabs/wazero) (`fd_write`, `path_open`, `clock_time_get`, `random_get`, `poll_oneoff`) and native Linux binaries/scripts via `ptrace` with Linux namespace isolation and `process_vm_readv` memory forensics.
3. **Interactive Forensic TUI (`gbrl-tui`)** — Live terminal interface for stepping syscalls, enforcing YAML security policies, tracking per-FD Shannon entropy writes (ransomware detection), and dumping tracee memory.

---

## Build

```bash
make build       # Builds ./bin/gbrl-tui and ./bin/gbrl-gate
make build-gate  # Builds ./bin/gbrl-gate only
make test        # Runs go test -race -v ./internal/...
```

---

## Usage

### 1. Behavioral Security Gate (`gbrl-gate`)

Probe an untrusted binary, script, or `.wasm` plugin and inspect its Behavioral Nutrition Label:

```bash
./bin/gbrl-gate [flags] <plugin> [args...]
```

Common flags:
- `--policy <file>` — YAML policy file (e.g. `configs/default_policy.yaml`)
- `--manifest <file>` — YAML/JSON declared capability manifest to diff against observed behavior
- `--profile <name>` — Trust score profile (`default`, `strict`, `permissive`)
- `--strict` — Shorthand for the `strict` threshold profile
- `--min-score <1-100>` — Override minimum trust score required to `PASS`
- `--timeout <duration>` — Maximum probe duration (default `5s`)
- `--json` — Emit machine-readable JSON (`NutritionLabel`, `TrustScore`, and raw `SyscallSummary`)
- `--no-color` / `--ascii` — Disable ANSI colors or use ASCII box-drawing characters
- `--no-namespaces` — Disable Linux namespace isolation for native probes
- `--install-cmd <cmd>` — Shell command to run on `PASS` (or after `[y/N]` prompt on `WARN`; skipped on `BLOCK`)

Deterministic exit codes:
- `0` — `PASS`
- `2` — `WARN`
- `3` — `BLOCK`
- `1` — Error / invalid usage

### 2. Interactive `ptrace` TUI (`gbrl-tui`)

Monitor and control a native Linux command interactively (requires root/`CAP_SYS_PTRACE`):

```bash
sudo ./bin/gbrl-tui [--policy configs/default_policy.yaml] /bin/python3 target_script.py
# or build & launch via:
sudo ./run.sh /bin/python3 target_script.py
```

TUI controls:
- **`[F1]`** — Toggle / step to next syscall
- **`[F2]`** — Send `SIGKILL` to tracee
- **`[F3]`** — Dump tracee memory
- **`[Q]`**  — Quit

Trace events are logged asynchronously to `/tmp/gbrl_tui_trace.csv`.

### 3. Standalone WASI Runner (`gbrl-wasm`)

Run a WASI-compatible `.wasm` binary through `wazero` with syscall interception:

```bash
go run ./cmd/gbrl-wasm [--sandbox <dir>] path/to/module.wasm [args...]
```

---

## Policy Configuration (`configs/default_policy.yaml`)

Policies are defined in YAML and control:
- **`block_syscalls`** — Syscalls blocked by default (e.g., `SYS_SOCKET`, `SYS_CONNECT`, `SYS_BIND`, `SYS_SENDTO`)
- **`allow_fs`** — Allowed filesystem path prefixes evaluated via a prefix trie
- **`heuristic`** — Sliding-window Shannon entropy threshold (`entropy_window`, `entropy_threshold`, `max_high_entropy_writes`)
- **`trust_score`** — `default`, `strict`, and `permissive` `min_score` / `warn_score` thresholds (`0–100`)

---

## Architecture

- **`cmd/gbrl-gate`** — CLI entrypoint for automated sandboxing, trust scoring, Behavioral Nutrition Labels, and gated installs
- **`cmd/gbrl-tui`** — Terminal dashboard (`tview`) for live `ptrace` syscall monitoring and entropy inspection
- **`cmd/gbrl-wasm`** — Standalone WASI sandbox runner using `wazero`
- **`internal/gate`** — Format auto-detection (`runner.go`), feature extraction (`features.go`), trust scoring (`scorer.go`), nutrition labels (`label.go`), and CLI/JSON rendering (`render.go`)
- **`internal/executor`** — `wazero` guest lifecycle and custom WASI syscall hooks
- **`internal/interceptor`** — Normalized `CallRecord` telemetry and interception interface
- **`internal/launcher`** — Child process spawner under `ptrace` with optional Linux namespace isolation
- **`internal/monitor`** — `ptrace` syscall entry/exit loop, policy enforcement, and memory inspection
- **`internal/memory`** — Tracee memory reading (`process_vm_readv`) and dump utilities
- **`internal/policy`** — YAML policy loader, blocked-syscall maps, path prefix trie, and trust score profiles
- **`internal/heuristic`** — Per-FD sliding-window Shannon entropy ransomware detector
- **`internal/telemetry`** — Lock-free ring buffer and async CSV trace writer
