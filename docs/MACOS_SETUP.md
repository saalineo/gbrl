# macOS Setup, Approval & Containment Guide

This document covers deploying `gbrl-watch` on macOS using Endpoint Security (`GBRLWatchES.systemextension`), Network Extension (`GBRLWatchNet.appex`), and Seatbelt + dedicated sandbox user isolation.

## 1. Prerequisites & Entitlements

1. Apple Developer account with approved entitlements:
   - `com.apple.developer.endpoint-security.client` (`macos/GBRLWatchES/GBRLWatchES.entitlements`)
   - `com.apple.developer.system-extension.install`
   - `com.apple.developer.networking.networkextension` (`app-proxy-provider` in `macos/GBRLWatchNet/GBRLWatchNet.entitlements`)
2. Provisioning profiles placed at `profiles/GBRLWatchES.provisionprofile` and `profiles/GBRLWatchNet.provisionprofile`.
3. `xcrun notarytool store-credentials` configured for `NOTARY_PROFILE`.

## 2. Build, Sign & Notarize

```bash
DEV_ID_APP="Developer ID Application: Your Org (TEAMID)" \
NOTARY_PROFILE="gbrl-notary" \
./scripts/macos_package.sh
```

The script builds a universal (`arm64` + `x86_64`) `gbrl-watch` binary, embeds provisioning profiles, signs with hardened runtime, submits to `xcrun notarytool`, staples the ticket, and verifies Gatekeeper (`spctl -a -vvv -t exec`).

## 3. System Settings Approval Steps

1. Drag `dist/macos/GBRLWatch.app` into `/Applications/`.
2. Launch `GBRLWatch.app` once to request System Extension and Network Extension activation.
3. Open **System Settings -> Privacy & Security**:
   - Under **Security**, click **Allow** for the blocked `GBRLWatchES` system extension.
   - Under **Privacy & Security -> Full Disk Access**, enable `GBRLWatchES` so Endpoint Security can observe file opens across protected paths.
4. Open **System Settings -> Network -> Filters / VPN & Filters** and approve the `GBRLWatchNet` transparent proxy filter.
5. Verify with:
   ```bash
   systemextensionsctl list
   gbrl-watch doctor
   ```

## 4. Dedicated Sandbox User Setup

Create the low-privilege `_gbrl_sandbox` user and grant workspace ACLs:

```bash
sudo ./scripts/macos_setup_sandbox_user.sh /path/to/agent-workspace
```

When running `gbrl-watch` in `balanced` or `strict` mode, `internal/contain/darwin` wraps the target command with `sandbox-exec` (blocking reads to `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/Library/Keychains`, and `/Library/Keychains`) and drops privileges to `_gbrl_sandbox` when invoked as root.

## 5. Known macOS Blind Spots & Linux VM Mode

`gbrl-watch doctor` explicitly surfaces macOS telemetry limits:
- **`hardware_id = partial`**: IOKit (`IOPlatformUUID`) reads are only visible when invoked via CLI tools (`ioreg`, `system_profiler`). Direct in-process IOKit calls are not intercepted by Endpoint Security.
- **`sysctl = blind`**: In-process `sysctl(3)` / `sysctlbyname(3)` calls are not visible to Endpoint Security.
- **`net = partial`**: `NETransparentProxyProvider` intercepts TCP/UDP from the sandboxed user and drops QUIC (`UDP/443`), routing HTTPS through the Go egress proxy; uncontained raw sockets can bypass if containment is disabled.

For workloads requiring **strict hardware/identity faking** (where `IOPlatformUUID`, `sysctl`, and all raw syscalls must be intercepted or spoofed), run the agent in **Linux VM mode** (e.g., Lima / OrbStack / QEMU running Linux with `gbrl-watch` ptrace + Landlock + seccomp).
