# gbrl User & Contributor Guide

This guide explains how to build, configure, and operate every tool in the **gbrl** suite (`gbrl-watch`, `gbrl-gate`, `gbrl-tui`, and `gbrl-wasm`), as well as how to customize policies/rules and contribute to the project.

---

## Table of Contents

1. [Prerequisites & Building](#1-prerequisites--building)
2. [`gbrl-watch` — Live Agent & Process Containment](#2-gbrl-watch--live-agent--process-containment)
3. [Containment Profiles & `--allow` Capability Grants](#3-containment-profiles--allow-capability-grants)
4. [Decoy Files & Level 2 TLS Inspection](#4-decoy-files--level-2-tls-inspection)
5. [`gbrl-gate` — Pre-Execution Behavioral Gate](#5-gbrl-gate--pre-execution-behavioral-gate)
6. [`gbrl-tui` — Interactive `ptrace` Forensic TUI (Linux)](#6-gbrl-tui--interactive-ptrace-forensic-tui-linux)
7. [`gbrl-wasm` — Standalone WASI Sandbox Runner](#7-gbrl-wasm--standalone-wasi-sandbox-runner)
8. [Policy & Rule Configuration](#8-policy--rule-configuration)
9. [Contributor Guide](#9-contributor-guide)

---

## 1. Prerequisites & Building

- **Go 1.26+**
- **Linux eBPF (optional):** `clang`, `llvm`, and `libbpf-dev` (`make build-ebpf`)
- **macOS Extensions (optional):** Xcode + Apple Developer entitlements (see [MACOS_SETUP.md](MACOS_SETUP.md))

```bash
# Build all primary binaries into ./bin/ (gbrl-tui, gbrl-gate, gbrl-watch)
make build

# Build individual binaries
make build-gate
make build-watch

# Build Linux eBPF object (./bin/watch.bpf.o)
make build-ebpf

# Cross-compile for Windows or macOS
GOOS=windows GOARCH=amd64 go build -o bin/gbrl-watch.exe ./cmd/watch
GOOS=windows GOARCH=amd64 go build -o bin/gbrl-gate.exe ./cmd/gate
GOOS=darwin GOARCH=arm64 go build -o bin/gbrl-watch ./cmd/watch
```

---

## 2. `gbrl-watch` — Live Agent & Process Containment

```bash
./bin/gbrl-watch <subcommand> [flags]
```

### `gbrl-watch doctor` — Check Host Capabilities & Blind Spots
Always run `doctor` first on a new machine. It probes OS privileges, containment primitives, and prints exact `full` / `partial` / `blind` coverage for every telemetry domain:

```bash
./bin/gbrl-watch doctor [--timeout 5s] [--json]
```

### `gbrl-watch run` — Run a Command Under Containment & Live Detection
Wraps an AI coding agent, build script, or CLI tool with containment, egress inspection, and behavioral detection:

```bash
./bin/gbrl-watch run [flags] <command> [args...]
```

| Flag | Default | Description |
|---|---|---|
| `--profile <name>` | `default` | Containment profile from `rules/profiles.yaml` (`observe`, `balanced`, `strict`). |
| `--workdir <dir>` | current dir | Working directory for the target command. |
| `--db <path>` | `gbrl-watch.db` | SQLite session store path (`""` disables persistence). |
| `--rules-dir <dir>` | `rules` | Directory containing `classes.yaml`, `rules.yaml`, and `profiles.yaml`. |
| `--alert-log <file>` | `""` | Optional sidecar log file for high-severity alerts. |
| `--timeout <duration>` | `30m` | Maximum watch duration before fail-closed termination. |
| `--decoy <path>` | none | Decoy/canary file path to monitor for exfiltration (repeatable or comma-separated). |
| `--allow <grant>` | none | Scoped capability grant (repeatable; see Section 3). |
| `--json` | `false` | Emit machine-readable JSON output. |

**Examples:**
```bash
# Observe-only mode (logs behavioral findings without blocking)
./bin/gbrl-watch run --profile observe -- python3 agent.py

# Balanced mode with workspace isolation
./bin/gbrl-watch run --profile balanced --workdir ./my-repo -- npm test

# Strict mode with decoy file and scoped git-push access
./bin/gbrl-watch run --profile strict --workdir ./my-repo --decoy .env.decoy --allow git-push -- claude
```

### `gbrl-watch report` — Inspect a Session Report
Generates a human-readable or JSON security report from the SQLite database or a saved summary JSON file:

```bash
./bin/gbrl-watch report [--db gbrl-watch.db] [--in summary.json] [--json] [session-id]
```

### `gbrl-watch profile` — Inspect Resource Classes & Profile Settings
Prints the resolved containment profile and resource taxonomy from `rules/classes.yaml`:

```bash
./bin/gbrl-watch profile [--name default] [--rules rules/classes.yaml] [--json]
```

### `gbrl-watch logs` & `logs purge` — Query or Prune Stored Sessions

```bash
# List recent sessions
./bin/gbrl-watch logs [--db gbrl-watch.db] [--json]

# Delete a specific session by ID
./bin/gbrl-watch logs --db gbrl-watch.db --delete <session-id>

# Purge sessions older than N days (default 30)
./bin/gbrl-watch logs purge [--db gbrl-watch.db] [--days 30] [--json]
```

---

## 3. Containment Profiles & `--allow` Capability Grants

Profiles are defined in `rules/profiles.yaml`:
- **`observe`** — Telemetry and detection only; no filesystem/network containment.
- **`balanced`** — Enables workspace filesystem containment and isolates/unshares network unless granted.
- **`strict`** — Maximum lockdown (Landlock + seccomp / Seatbelt / Job+WFP) with network denied by default.

When running in `balanced` or `strict` mode, grant only the exact capabilities a legitimate workflow needs using `--allow`:

| Grant | Effect |
|---|---|
| `--allow git-push` / `--allow net` | Allows outbound network through the egress proxy. |
| `--allow toolchain=/opt/rust` | Grants read-only (`allow_ro`) access to an absolute path. |
| `--allow rw=/path/to/cache` | Grants read-write (`allow_rw`) access to an absolute path. |
| `--allow env=OPENAI_API_KEY` | Allows passing a specific environment variable into the sandbox. |
| `--allow docker-socket` | Grants RW access to `/var/run/docker.sock` (emits a **DANGEROUS GRANT** warning). |

---

## 4. Decoy Files & Level 2 TLS Inspection

To catch agents or plugins that exfiltrate secrets over **HTTPS**, initialize `gbrl`'s local root CA and pass `--decoy`:

```bash
# 1. Initialize the local CA (stored in ~/.gbrl/ca by default)
./bin/gbrl-watch ca init [--dir ~/.gbrl/ca]

# 2. Run with a decoy file; gbrl-watch injects CA trust env vars automatically
./bin/gbrl-watch run --profile strict --decoy .env.decoy --allow net -- node suspicious.js

# 3. Remove the local CA when no longer needed
./bin/gbrl-watch ca purge [--dir ~/.gbrl/ca]
```

`gbrl-watch` sets `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `GIT_SSL_CAINFO` inside the sandboxed environment and scans decrypted outbound payloads for the decoy token (`decoy-leaked` rule).

---

## 5. `gbrl-gate` — Pre-Execution Behavioral Gate

Probe an untrusted `.wasm` module, native ELF binary, or script before installing or running it in CI or locally:

```bash
./bin/gbrl-gate [flags] <plugin> [args...]
```

| Flag | Default | Description |
|---|---|---|
| `--policy <file>` | built-in | YAML policy file (e.g., `configs/default_policy.yaml`). |
| `--manifest <file>` | none | YAML/JSON declared capability manifest to diff against observed behavior. |
| `--profile <name>` | `default` | Trust score threshold profile (`default`, `strict`, `permissive`). |
| `--strict` | `false` | Shorthand for `--profile strict`. |
| `--min-score <1-100>` | profile | Override minimum trust score required to `PASS`. |
| `--timeout <duration>` | `5s` | Maximum sandbox probe duration. |
| `--json` | `false` | Emit machine-readable JSON (`NutritionLabel`, `TrustScore`, `SyscallSummary`). |
| `--no-color` / `--ascii` | `false` | Disable ANSI colors or use ASCII box-drawing characters. |
| `--no-namespaces` | `false` | Disable Linux namespace isolation for native probes. |
| `--install-cmd <cmd>` | none | Command to execute on `PASS` (prompts `[y/N]` on `WARN`; skipped on `BLOCK`). |
| `--report-dir <dir>` | `~/.gbrl/reports` | Directory for forensic audit bundles (`syscalls.csv`, `nutrition_label.json`, `memory.bin`). |

**Exit codes (for CI/CD):**
- `0` — `PASS`
- `2` — `WARN`
- `3` — `BLOCK`
- `1` — Error / invalid usage

**Example:**
```bash
./bin/gbrl-gate --strict --policy configs/default_policy.yaml --report-dir ./audit ./plugin.wasm
```

---

## 6. `gbrl-tui` — Interactive `ptrace` Forensic TUI (Linux)

Step through syscalls live, enforce YAML policies, monitor per-FD Shannon entropy, and dump tracee memory (requires root / `CAP_SYS_PTRACE`):

```bash
sudo ./bin/gbrl-tui [--policy configs/default_policy.yaml] /usr/bin/python3 target_script.py
# or build & launch via:
sudo ./run.sh /usr/bin/python3 target_script.py
```

**Controls:**
- **`[F1]`** — Toggle / step to next syscall
- **`[F2]`** — Send `SIGKILL` to tracee
- **`[F3]`** — Dump tracee memory
- **`[Q]`** — Quit

Trace events are written asynchronously to `/tmp/gbrl_tui_trace.csv`.

---

## 7. `gbrl-wasm` — Standalone WASI Sandbox Runner

Run a WASI-compatible `.wasm` binary through `wazero` with syscall interception:

```bash
go run ./cmd/wasm [--sandbox <dir>] path/to/module.wasm [args...]
```

---

## 8. Policy & Rule Configuration

- **`configs/default_policy.yaml`** — Controls `block_syscalls`, `allow_fs` prefix trie, `heuristic` Shannon entropy thresholds (`entropy_window`, `entropy_threshold`, `max_high_entropy_writes`), and `trust_score` profiles (`default`, `strict`, `permissive`).
- **`rules/classes.yaml`** — Cross-platform path & registry taxonomy (`device_id`, `mac`, `hardware`, `local_ports`, `network_if`, `credential`, `browser_store`, `persistence`, `anti_tamper`, `peripheral`, `input_device`) covering Linux, Windows, and macOS.
- **`rules/rules.yaml`** — Behavioral detection rules (including `collect-then-send` correlation and `decoy-leaked` detection).
- **`rules/profiles.yaml`** — Containment profiles for `gbrl-watch`.

---

## 9. Contributor Guide

### Repository Layout

| Path | Purpose |
|---|---|
| `cmd/watch` | Live agent/process watcher CLI (`run`, `report`, `doctor`, `profile`, `logs`, `ca`) |
| `cmd/gate` | Pre-execution behavioral gate CLI and Behavioral Nutrition Label renderer |
| `cmd/tui` | Interactive `tview` `ptrace` monitor & entropy dashboard |
| `cmd/wasm` | Standalone `wazero` WASI runner |
| `internal/capture/` | OS-agnostic `Backend`/`Session` interfaces + `ptrace` (Linux), `ebpf` (Linux), `etw` (Windows), `es` (macOS) |
| `internal/contain/` | OS-native containment: `linux` (Landlock/seccomp), `windows` (Job/ACL/WFP), `darwin` (Seatbelt/user) |
| `internal/detector/` | Resource classifier (`classes.yaml`), rule engine (`rules.yaml`), and verdict scoring |
| `internal/egress/` | Local egress proxy, sandbox forwarder, Level 2 CA, and decoy stream scanner |
| `internal/gate/` | Format detection, runner, feature extraction, trust scorer, nutrition labels, forensics |
| `internal/executor/` | `wazero` WASI runtime and syscall hooks |
| `internal/heuristic/` | Per-FD sliding-window Shannon entropy ransomware detector |
| `internal/policy/` | YAML policy loader, prefix trie, profiles, and `--allow` capability grants |
| `internal/session/` & `internal/store/` | Process tree tracking, fail-closed cleanup, SQLite persistence, and reporting |
| `macos/` | Swift Endpoint Security (`GBRLWatchES`) and Network Extension (`GBRLWatchNet`) targets |

### Running Tests

```bash
# Run the full test suite with race detector
make test

# Run specific package suites
go test -v ./internal/detector/... ./internal/egress/... ./internal/gate/...
```

When adding new path patterns or detection rules, update `rules/classes.yaml` or `rules/rules.yaml` and add regression cases to `internal/detector/classifier_test.go` or `internal/detector/rules_test.go`.
