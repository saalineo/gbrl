# gbrl

<p align="center">
  <img src="assets/gbrl-logo.svg" alt="gbrl — Restraining Wings logo" width="160">
</p>

<p align="center">
  <strong>Behavioral Security Gate, Runtime Containment Sandbox &amp; Egress Monitor for Plugins and AI Agents</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=for-the-badge&logo=go" alt="Go 1.26">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20WASM-brightgreen?style=for-the-badge" alt="Platform">
  <img src="https://img.shields.io/badge/runtime-wazero%201.12-8A2BE2?style=for-the-badge" alt="Wazero">
  <img src="https://img.shields.io/badge/license-MIT-blue?style=for-the-badge" alt="License">
</p>

---

## What Is `gbrl`?

**gbrl** (*General Binary Restractor & Logger*) is an OS-boundary security tool written in Go. It is built for two critical moments in modern software and AI workflows:

1. **Before you trust or install code (`gbrl-gate`):** Runs an unknown `.wasm` module, Linux ELF binary, or script inside an ephemeral, zero-side-effect sandbox, intercepts its syscalls, scores its runtime behavior (`0–100`), and emits a **Behavioral Nutrition Label** with a deterministic `PASS` / `WARN` / `BLOCK` verdict.
2. **While AI agents or untrusted tools run (`gbrl-watch`):** Wraps live sessions with OS-native telemetry (Linux `ebpf`/`ptrace`, Windows `ETW`, macOS `Endpoint Security`), filesystem/process containment, and a local egress inspection proxy that catches credential harvesting and secret exfiltration in real time.

---

## The Ideology: Assume Compromise at the Boundary

Traditional security relies on **static trust**: package signatures, permission manifests, or assuming that a tool you installed yesterday will behave safely today. In the era of autonomous AI coding agents, MCP servers, and community skill marketplaces, static trust is broken:

- A benign plugin can be compromised in a patch update.
- A trusted AI coding agent can be hijacked mid-session via **indirect prompt injection** inside a `README.md`, GitHub issue, or tool output.
- Static scanners miss obfuscated payloads, runtime downloads, and multi-step **collect-then-send** exfiltration.

**`gbrl` treats every plugin, script, and AI agent as untrusted at runtime.** Instead of asking code what it promises to do, `gbrl` enforces least privilege at the OS boundary, plants decoy secrets, inspects outbound traffic, and surfaces platform blind spots honestly (`full` / `partial` / `blind`) via `gbrl-watch doctor`.

---

## Why `gbrl` Exists: Recent Plugin & AI Agent Data-Stealing Incidents

Developers routinely run third-party extensions, skills, and AI agents with full access to their home directory. Recent supply-chain and agentic attacks have exploited this exact gap:

- **UmberFinch & ClawHub / OpenClaw Skill Attacks:** Malicious community skills and threat campaigns such as **UmberFinch** disguised themselves as helpful developer and crypto utilities while silently reading `~/.ssh/id_rsa`, `~/.aws/credentials`, `.env` files, browser stores, and macOS Keychains, then exfiltrating them to attacker-controlled servers.
- **IDE Extension & MCP Server Compromises (VS Code / Cursor / npm / PyPI):** Trojaning developer extensions, typosquatted packages, and rogue MCP servers have harvested GitHub tokens, cloud credentials, and session cookies in the background during normal coding sessions.
- **Prompt-Injection "Collect-Then-Send" Exfiltration:** Even well-intentioned AI agents can be tricked by untrusted repository content into reading local secrets (`~/.kube/config`, `.env`, SSH keys) and uploading them via `curl`, `fetch`, or QUIC (`UDP/443`).

---

## What `gbrl` Prevents

| Threat Vector | How `gbrl` Stops or Surfaces It |
|---|---|
| **Credential & Keychain Theft** | Classifies and blocks unauthorized reads of `~/.ssh/`, `~/.aws/`, `~/.gnupg/`, `~/.kube/config`, browser stores, and macOS Keychains (`rules/classes.yaml`). |
| **Collect-Then-Send Exfiltration** | Correlates sensitive file reads followed by outbound network connections (`collect-then-send` rule in `rules/rules.yaml`). |
| **Secret & Canary Leaks in Traffic** | Seeds decoy files (`--decoy`) and scans HTTP/HTTPS egress payloads via the Level 2 TLS proxy (`decoy-leaked` rule). |
| **Direct IP & QUIC (`UDP/443`) Bypass** | Routes outbound traffic through `127.0.0.1:3128` / `8443` and blocks QUIC/raw socket bypasses via WFP (Windows), Network Extension (macOS), and namespaces/seccomp (Linux). |
| **Persistence & Tampering** | Flags and blocks writes to `~/.bashrc`, `~/.zshrc`, `systemd`/`cron`, Windows `Run` keys, and macOS `LaunchAgents`/`LaunchDaemons`. |
| **Host Fingerprinting** | Detects reads of `/etc/machine-id`, DMI/BIOS UUIDs, `MachineGuid`, and `NetworkInterfaces.plist`. |
| **Ransomware-Style Encryption** | Tracks per-FD sliding-window Shannon entropy writes (`internal/heuristic`) to catch rapid high-entropy file overwrites. |

---

## How It Works

```mermaid
flowchart LR
    Target["Plugin / Script / AI Agent"] --> GateOrWatch{"gbrl-gate or gbrl-watch"}
    GateOrWatch -->|"WASM"| Wazero["wazero WASI Hooks"]
    GateOrWatch -->|"Linux"| Linux["eBPF / ptrace + Landlock + seccomp"]
    GateOrWatch -->|"Windows"| Win["ETW + Job Objects + ACL + WFP"]
    GateOrWatch -->|"macOS"| Mac["Endpoint Security + NETransparentProxy + Seatbelt"]
    Wazero --> Telemetry["Normalized CallRecord v2"]
    Linux --> Telemetry
    Win --> Telemetry
    Mac --> Telemetry
    Telemetry --> Detector["Classifier + Rule Engine + Entropy"]
    Target -->|"Outbound HTTP/HTTPS"| Proxy["Egress Proxy + Level 2 CA + Decoy Scanner"]
    Proxy --> Detector
    Detector --> Output["Verdict / Alerts / SQLite Store / Forensic Bundle"]
```

- **Unified Telemetry (`CallRecord` v2):** Every OS backend normalizes process, filesystem, network, and entropy events into a single schema (`internal/interceptor`).
- **Containment Profiles:** Run in `observe` (telemetry only), `balanced` (workspace isolation + egress proxy), or `strict` (maximum lockdown + `--allow` scoped grants).
- **Honest Capability Reporting:** `gbrl-watch doctor` reports exact `full`, `partial`, and `blind` coverage on your host—never claiming visibility it doesn't have (e.g., macOS in-process `sysctl` or Windows user-space cached reads without a minifilter).

---

## Quick Start

```bash
# 1. Build all binaries (gbrl-watch, gbrl-gate, gbrl-tui)
make build

# 2. Check your host's capture & containment capabilities
./bin/gbrl-watch doctor

# 3. Run an AI coding agent in strict containment with a decoy canary file
./bin/gbrl-watch run --profile strict --workdir ./my-repo --decoy .env.decoy --allow git-push -- claude

# 4. Gate an untrusted plugin before installing it
./bin/gbrl-gate --strict ./suspicious-plugin.wasm
```

---

## Documentation

- **[User & Contributor Guide](docs/USER_GUIDE.md)** — Complete CLI reference (`gbrl-watch`, `gbrl-gate`, `gbrl-tui`, `gbrl-wasm`), all flags, containment profiles, `--allow` grants, decoy/CA setup, policy tuning, and contributor instructions.
- **[Architecture & Release Audit](docs/ARCHITECTURE.md)** — Cross-platform backend matrix, honest blind spots, and release checklist.
- **[macOS Setup & Notarization](docs/MACOS_SETUP.md)** — Apple entitlements, signing, notarization, System Settings approvals, and `_gbrl_sandbox` setup.

---

## License

`gbrl` is licensed under the **MIT License**. See [LICENSE](LICENSE).
