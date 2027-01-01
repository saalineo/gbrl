# gbrl

<p align="center">
  <img src="assets/gbrl-logo.svg" alt="gbrl — Restraining Wings logo" width="160">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=for-the-badge&logo=go" alt="Go 1.26">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20WASM-brightgreen?style=for-the-badge" alt="Platform">
  <img src="https://img.shields.io/badge/runtime-wazero%201.12-8A2BE2?style=for-the-badge" alt="Wazero">
  <img src="https://img.shields.io/badge/license-MIT-blue?style=for-the-badge" alt="License">
</p>

**gbrl** (*General Binary Restractor & Logger*) is a cross-platform behavioral security gate, runtime containment sandbox, and syscall/egress monitor written in Go.

It is built to stop untrusted **plugins, CLI tools, scripts, WebAssembly modules, and autonomous AI coding agents** from silently stealing credentials, fingerprinting hosts, encrypting files, or exfiltrating secrets over the network—both **before installation** (`gbrl-gate`) and **during live execution** (`gbrl-watch`).

---

## Why `gbrl` Exists: Recent Plugin & AI Agent Data-Stealing Incidents

Modern developer workflows increasingly run third-party plugins, skills, MCP servers, and AI coding agents with full user privileges—meaning any compromised extension or prompt-injected agent can read `~/.ssh`, `~/.aws`, `.env`, browser cookie/password stores, and OS keychains.

- **Malicious AI Agent Skills & Plugin Marketplaces (e.g., ClawHub / OpenClaw & UmberFinch Campaigns):** Malicious community skills and threat campaigns such as **UmberFinch** disguised as developer utilities were caught silently reading `~/.ssh/id_rsa`, `~/.aws/credentials`, `.env` files, and macOS Keychain / browser profiles, then exfiltrating them to attacker-controlled endpoints.
- **IDE Extension & MCP Server Supply-Chain Compromises (VS Code / Cursor / npm / PyPI):** Compromised extensions, typosquatted packages, and rogue MCP servers have harvested GitHub tokens, cloud credentials, and browser session cookies in the background during normal coding sessions.
- **Prompt-Injection "Collect-Then-Send" Exfiltration:** Even benign AI agents can be hijacked via poisoned READMEs, GitHub issues, or tool outputs to read local secrets and exfiltrate them through `curl`, `fetch`, or QUIC (`UDP/443`).

**`gbrl` assumes code and agents will try to misbehave.** Instead of relying solely on static signatures or self-declared manifests, `gbrl` observes and constrains what the process *actually does* at the OS boundary.

---

## What `gbrl` Prevents

- **Credential & Secret Harvesting:** Detects and blocks unauthorized reads of `~/.ssh/`, `~/.aws/`, `~/.gnupg/`, `~/.kube/config`, browser stores, macOS Keychains, and workspace secrets.
- **Collect-Then-Send & Decoy Leaks:** Correlates sensitive file reads followed by outbound network connections (`collect-then-send`) and flags canary/decoy leaks (`decoy-leaked`) inside HTTP/HTTPS egress streams.
- **Egress & QUIC Bypass:** Forces outbound traffic through a local inspection proxy with optional Level 2 TLS inspection and blocks direct raw IP / QUIC (`UDP/443`) bypasses.
- **Persistence & Host Fingerprinting:** Flags writes to shell rc files, `systemd`/`cron`, Windows `Run` keys, and macOS `LaunchAgents`, as well as reads of `machine-id`, DMI UUIDs, and `NetworkInterfaces.plist`.
- **Ransomware-Style Encryption:** Tracks per-FD sliding-window Shannon entropy writes to catch rapid high-entropy file overwrites.

---

## How It Works

1. **Pre-Execution Behavioral Gate (`gbrl-gate`):** Auto-detects `.wasm` (`\0asm`), native ELF (`\x7fELF`), and shebang (`#!`) targets; runs them in an ephemeral zero-side-effect sandbox (`wazero` for WASM, `ptrace` + namespaces for Linux); scores runtime behavior (`0–100`); and outputs a **Behavioral Nutrition Label** with deterministic exit codes (`0` = `PASS`, `2` = `WARN`, `3` = `BLOCK`).
2. **Live Agent & Session Containment (`gbrl-watch`):** Wraps AI agents and CLI sessions with OS-native telemetry and containment:
   - **Linux:** `ebpf` (cgroup-scoped tracepoints/LSM) with `ptrace` fallback + Landlock + seccomp + namespaces + egress proxy.
   - **Windows:** Kernel ETW + Job Objects + ACLs + WFP egress containment.
   - **macOS:** Endpoint Security (`GBRLWatchES`) + `NETransparentProxyProvider` (`GBRLWatchNet`) + Seatbelt / `_gbrl_sandbox`.
3. **Interactive Forensic TUI (`gbrl-tui`):** Live terminal dashboard for stepping syscalls, inspecting Shannon entropy, and dumping tracee memory.

---

## Quick Start

```bash
# Build all binaries
make build

# Probe host telemetry coverage & blind spots
./bin/gbrl-watch doctor

# Run an AI agent in strict containment with a decoy file
./bin/gbrl-watch run --profile strict --workdir ./my-repo --decoy .env.decoy -- claude

# Gate an untrusted plugin before installing
./bin/gbrl-gate --strict ./plugin.wasm
```

---

## Documentation

- **[User & Contributor Guide](file:///home/oxide/Desktop/gbrl/docs/USER_GUIDE.md)** — Complete CLI reference (`gbrl-watch`, `gbrl-gate`, `gbrl-tui`, `gbrl-wasm`), all flags, policies, rules, and contributor instructions.
- **[Architecture & Release Audit](file:///home/oxide/Desktop/gbrl/docs/ARCHITECTURE.md)** — Cross-platform backend matrix, blind spots, and release checklist.
- **[macOS Setup & Notarization](file:///home/oxide/Desktop/gbrl/docs/MACOS_SETUP.md)** — Apple entitlements, signing, notarization, System Settings approvals, and `_gbrl_sandbox` setup.

---

## License

`gbrl` is licensed under the **MIT License**. See [LICENSE](file:///home/oxide/Desktop/gbrl/LICENSE).
