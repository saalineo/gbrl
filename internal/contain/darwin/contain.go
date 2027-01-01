// Package darwin provides macOS containment primitives using Seatbelt
// (sandbox-exec) and dedicated low-privilege sandbox user execution.
package darwin

import (
	"fmt"
	"path/filepath"
	"strings"
)

// DefaultSandboxUser is the dedicated low-privilege macOS account created by
// scripts/macos_setup_sandbox_user.sh.
const DefaultSandboxUser = "_gbrl_sandbox"

// Config configures macOS workspace containment.
type Config struct {
	Workspace   string
	SandboxUser string
	HostHome    string
	AllowNet    bool
}

// BuildSeatbeltProfile generates an SBPL (Sandbox Profile Language) profile
// that grants workspace-only write access and explicitly denies reads to the
// host user's SSH keys, cloud credentials, and macOS Keychains.
func BuildSeatbeltProfile(cfg Config) string {
	ws := cfg.Workspace
	if ws == "" {
		ws = "."
	}
	if abs, err := filepath.Abs(ws); err == nil {
		ws = abs
	}

	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(allow default)\n\n")

	// Deny reading sensitive host credential stores and keychains.
	b.WriteString("; Block host credential stores and Keychains\n")
	denyPaths := []string{
		"/Library/Keychains",
	}
	if cfg.HostHome != "" {
		home := filepath.Clean(cfg.HostHome)
		denyPaths = append(denyPaths,
			filepath.Join(home, ".ssh"),
			filepath.Join(home, ".aws"),
			filepath.Join(home, ".gnupg"),
			filepath.Join(home, ".kube"),
			filepath.Join(home, "Library", "Keychains"),
		)
	}
	for _, p := range denyPaths {
		fmt.Fprintf(&b, "(deny file-read* (subpath %q))\n", p)
	}

	// Restrict file writes to the workspace and standard macOS temp dirs.
	b.WriteString("\n; Restrict writes to workspace and temp directories\n")
	b.WriteString("(deny file-write*)\n")
	writePaths := []string{
		ws,
		"/private/tmp",
		"/tmp",
		"/private/var/folders",
		"/dev/null",
	}
	for _, p := range writePaths {
		fmt.Fprintf(&b, "(allow file-write* (subpath %q))\n", p)
	}
	b.WriteString("(allow file-write* (literal \"/dev/null\"))\n")

	if !cfg.AllowNet {
		b.WriteString("\n; Block direct outbound network (egress must go via proxy/NE)\n")
		b.WriteString("(deny network-outbound (remote ip))\n")
		b.WriteString("(allow network-outbound (remote ip \"localhost:*\"))\n")
	}

	return b.String()
}
