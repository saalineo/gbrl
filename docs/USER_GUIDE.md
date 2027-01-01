# gbrl User & Contributor Guide

This guide covers building `gbrl`, running every CLI tool and subcommand (`gbrl-watch`, `gbrl-gate`, `gbrl-tui`, `gbrl-wasm`), configuring policies and rules, and contributing to the codebase.

---

## 1. Building & Installing

Requires **Go 1.26+**.

```bash
# Build all primary binaries (./bin/gbrl-tui, ./bin/gbrl-gate, ./bin/gbrl-watch)
make build

# Build individual binaries
make build-gate
make build-watch

# Build Linux eBPF object (./bin/watch.bpf.o; requires clang & llvm-strip)
make build-ebpf

# Cross-compile for Windows or macOS
GOOS=windows GOARCH=amd64 go build -o bin/gbrl-watch.exe ./cmd/watch
GOOS=windows GOARCH=amd64 go build -o bin/gbrl-gate.exe ./cmd/gate
GOOS=darwin GOARCH=arm64 go build -o bin/gbrl-watch ./cmd/watch
```

For macOS System Extension / Network Extension signing, notarization, and System Settings approval, see [MACOS_SETUP.md](MACOS_SETUP.md).

---

## 2. `gbrl-watch` — Live Agent & Process Containment

```bash
./bin/gbrl-watch <subcommand> [flags]
```

### `gbrl-watch run` — Run a command under containment and live detection
```bash
./bin/gbrl-watch run [flags] <command> [args...]
```

Flags:
- `--profile <name>` — Watch/containment profile from `rules/profiles.yaml` (default `default`; e.g., `observe`, `balanced`, `strict`).
- `--workdir <dir>` — Working directory for the target command.
- `--db <path>` — Path to SQLite session store database (default `gbrl-watch.db`; pass `""` to disable).
- `--rules-dir <dir>` — Directory containing `classes.yaml`, `rules.yaml`, and `profiles.yaml` (default `rules`).
- `--alert-log <file>` — Optional sidecar log file for high-severity alerts.
- `--timeout <duration>` — Maximum watch duration (default `30m`).
- `--decoy <path>` — Decoy/canary file path to seed and monitor for exfiltration (repeatable or comma-separated).
- `--allow <grant>` — Scoped capability grant (repeatable), e.g., `--allow git-push`, `--allow toolchain=/opt/rust`, `--allow env=OPENAI_API_KEY`, `--allow docker-socket`.
- `--json` — Emit machine-readable JSON output.

Example (run an AI coding agent in `strict` mode with a decoy file and scoped `git-push` grant):
```bash
./bin/gbrl-watch run --profile strict --workdir ./my-repo --decoy .env.decoy --allow git-push -- claude
```

### `gbrl-watch doctor` — Probe host telemetry capabilities & blind spots
Checks OS privileges, containment primitives (Landlock, seccomp, ETW, Endpoint Security), and prints exact `full` / `partial` / `blind` coverage per telemetry domain:
```bash
./bin/gbrl-watch doctor [--timeout 5s] [--json]
```

### `gbrl-watch report` — Inspect a recorded session
Generates a human-readable or JSON security report from the SQLite store or a saved summary JSON file:
```bash
./bin/gbrl-watch report [--db gbrl-watch.db] [--in summary.json] [--json] [session-id]
```

### `gbrl-watch profile` — Inspect resource classes & profile settings
Prints the resolved containment profile and resource taxonomy from `rules/classes.yaml`:
```bash
./bin/gbrl-watch profile [--name default] [--rules rules/classes.yaml] [--json]
```

### `gbrl-watch logs` & `logs purge` — Query or prune stored sessions
```bash
# List recent sessions or delete a specific session by ID
./bin/gbrl-watch logs [--db gbrl-watch.db] [--delete <session-id>] [--json]

# Purge sessions older than N days (default 30)
./bin/gbrl-watch logs purge [--db gbrl-watch.db] [--days 30] [--json]
```

### `gbrl-watch ca` — Manage the Level 2 HTTPS inspection CA
Used for TLS egress inspection and decoy secret scanning:
```bash
# Initialize a local root CA (defaults to ~/.gbrl/ca)
./bin/gbrl-watch ca init [--dir ~/.gbrl/ca]

# Remove the local root CA
./bin/gbrl-watch ca purge [--dir ~/.gbrl/ca]
```

---

## 3. `gbrl-gate` — Pre-Execution Behavioral Gate

Probe an untrusted `.wasm` module, native ELF binary, or script before installing or running it:

```bash
./bin/gbrl-gate [flags] <plugin> [args...]
```

Flags:
- `--policy <file>` — YAML policy file (e.g., `configs/default_policy.yaml`).
- `--manifest <file>` — YAML/JSON declared capability manifest to diff against observed runtime behavior.
- `--profile <name>` — Trust score threshold profile (`default`, `strict`, `permissive`).
- `--strict` — Shorthand for `--profile strict`.
- `--min-score <1-100>` — Override minimum trust score required to `PASS`.
- `--timeout <duration>` — Maximum sandbox probe duration (default `5s`).
- `--json` — Emit machine-readable JSON (`NutritionLabel`, `TrustScore`, and `SyscallSummary`).
- `--no-color` / `--ascii` — Disable ANSI colors or use ASCII box-drawing characters.
- `--no-namespaces` — Disable Linux namespace isolation for native probes.
- `--install-cmd <cmd>` — Shell command to execute automatically on `PASS` (prompts `[y/N]` on `WARN`; skipped on `BLOCK`).
- `--report-dir <dir>` — Directory for forensic audit bundles on `BLOCK` or critical violations (default `~/.gbrl/reports`).

Deterministic exit codes (for CI/CD pipelines):
- `0` — `PASS`
- `2` — `WARN`
- `3` — `BLOCK`
- `1` — Error / invalid usage

Example:
```bash
./bin/gbrl-gate --strict --policy configs/default_policy.yaml --report-dir ./audit ./suspicious-plugin.wasm
```

---

## 4. `gbrl-tui` — Interactive `ptrace` Forensic TUI (Linux)

Step through syscalls live, enforce YAML policies, monitor per-FD Shannon entropy, and dump tracee memory (requires root / `CAP_SYS_PTRACE`):

```bash
sudo ./bin/gbrl-tui [--policy configs/default_policy.yaml] /usr/bin/python3 target_script.py
# or build & launch via:
sudo ./run.sh /usr/bin/python3 target_script.py
```

Controls:
- **`[F1]`** — Toggle / step to next syscall
- **`[F2]`** — Send `SIGKILL` to tracee
- **`[F3]`** — Dump tracee memory
- **`[Q]`** — Quit

Trace events are written asynchronously to `/tmp/gbrl_tui_trace.csv`.

---

## 5. `gbrl-wasm` — Standalone WASI Sandbox Runner

Run a WASI-compatible `.wasm` binary through `wazero` with syscall interception:

```bash
go run ./cmd/wasm [--sandbox <dir>] path/to/module.wasm [args...]
```

---

## 6. Configuration & Rules

- **`configs/default_policy.yaml`** — Controls `block_syscalls`, `allow_fs` prefix trie, `heuristic` Shannon entropy thresholds (`entropy_window`, `entropy_threshold`, `max_high_entropy_writes`), and `trust_score` profiles (`default`, `strict`, `permissive`).
- **`rules/classes.yaml`** — Cross-platform path & registry taxonomy (`device_id`, `mac`, `hardware`, `local_ports`, `network_if`, `credential`, `browser_store`, `persistence`, `anti_tamper`, `peripheral`, `input_device`) covering Linux, Windows, and macOS.
- **`rules/rules.yaml`** — Behavioral detection rules (including `collect-then-send` correlation and `decoy-leaked` detection).
- **`rules/profiles.yaml`** — Containment profiles for `gbrl-watch`.

---

## 7. Contributor Guide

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
