# gbrl Architecture & Cross-Platform Release Audit

## 1. System Overview

`gbrl` separates **capture**, **containment**, **egress inspection**, **detection**, and **persistence** into OS-agnostic interfaces with OS-native backends:

| Layer | Linux | Windows | macOS |
|---|---|---|---|
| **Capture** | `internal/capture/ptrace` (fallback) + `internal/capture/ebpf` (cgroup-scoped tracepoints/LSM) | `internal/capture/etw` (Kernel Process/File/Registry/Network) | `internal/capture/es` (`GBRLWatchES` System Extension via `LOCAL_PEERCRED` IPC) |
| **Containment** | `internal/contain/linux` (Landlock, seccomp, namespaces) | `internal/contain/windows` (Job Objects, ACLs, WFP) | `internal/contain/darwin` (`sandbox-exec` Seatbelt + `_gbrl_sandbox`) |
| **Egress** | `internal/egress` (loopback forwarder + Level 2 TLS CA) | `internal/egress` + WFP | `internal/egress` + `GBRLWatchNet` (`NETransparentProxyProvider`, blocks QUIC UDP/443) |
| **Detection** | `internal/detector` (`rules/classes.yaml`, `rules/rules.yaml`) | Shared | Shared |
| **Storage** | `internal/store` (SQLite `modernc.org/sqlite`) | Shared | Shared |

## 2. Capture Backends & Honest Blind Spots

Every backend implements `capture.Backend` (`Preflight` + `Start`), surfacing `full` / `partial` / `blind` coverage in `gbrl-watch doctor`:
- **Linux (`ebpf` / `ptrace`):** `proc=full`, `fs=full`, `net=full` (when `CAP_BPF`/`CAP_PERFMON` + BTF or `ptrace` active; `TracerPid` stays `0` under `ebpf`).
- **Windows (`etw`):** `fs=partial` (user-space cached reads without minifilter), `net=partial` (WFP proxy enforcement; WMI/Registry IDs non-fakeable).
- **macOS (`es`):** `proc=full`, `fs=full`, `net=partial`, `hardware_id=partial` (IOKit `IOPlatformUUID` only visible via CLI tools), `sysctl=blind`.

## 3. Release & Security Audit Checklist

- [ ] `make test` (`go test -race -v ./internal/...`) passes on Linux.
- [ ] Windows CI (`.github/workflows/windows.yml`): `gbrl-watch.exe` and `gbrl-gate.exe` build cleanly and unit/detector/policy/egress/session/store tests pass.
- [ ] macOS cross-compile (`GOOS=darwin GOARCH=arm64` and `amd64`) succeeds; signed & notarized `GBRLWatch.app` passes `spctl -a -vvv -t exec`.
- [ ] `gbrl-gate` deterministic exit codes (`0=PASS`, `2=WARN`, `3=BLOCK`, `1=ERROR`) verified.
- [ ] Level 2 CA (`gbrl-watch ca init/purge`) stores private keys with `0600` permissions on POSIX hosts.
