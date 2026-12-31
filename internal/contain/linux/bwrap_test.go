//go:build linux

package linux

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBuildBwrapArgs(t *testing.T) {
	baseDir := t.TempDir()
	layout, err := PrepareSandboxLayout("balanced", baseDir, nil)
	if err != nil {
		t.Fatalf("PrepareSandboxLayout: %v", err)
	}
	defer layout.Cleanup()

	ws := t.TempDir()
	args, err := BuildBwrapArgs(BwrapConfig{
		Profile:      "balanced",
		Workspace:    ws,
		Layout:       layout,
		AllowPathsRO: []string{"/opt/rust"},
		AllowedEnv: map[string]string{
			"OPENAI_API_KEY":           "test-key",
			"SSH_AUTH_SOCK":            "/tmp/ssh.sock",
			"DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/dbus",
		},
	}, []string{"/bin/echo", "hello"})
	if err != nil {
		t.Fatalf("BuildBwrapArgs: %v", err)
	}

	for _, required := range []string{
		"--die-with-parent",
		"--clearenv",
		"--unshare-user",
		"--unshare-pid",
		"--unshare-net",
		"--unshare-ipc",
		"--unshare-uts",
		"--proc",
		"--dev",
		"--tmpfs",
	} {
		if !slices.Contains(args, required) {
			t.Errorf("missing required bwrap flag %q in %v", required, args)
		}
	}

	joined := strings.Join(args, " ")
	if strings.Contains(joined, "/sys ") || strings.HasSuffix(joined, "/sys") {
		t.Errorf("bwrap args must not bind /sys: %s", joined)
	}
	if !strings.Contains(joined, "--ro-bind /usr /usr") {
		t.Errorf("expected --ro-bind /usr /usr in %s", joined)
	}
	if !strings.Contains(joined, "--ro-bind "+layout.EtcDir+" /etc") {
		t.Errorf("expected --ro-bind $S/etc /etc in %s", joined)
	}
	if !strings.Contains(joined, "--ro-bind /opt/rust /opt/rust") {
		t.Errorf("expected toolchain --ro-bind /opt/rust in %s", joined)
	}
	if !strings.Contains(joined, "--setenv OPENAI_API_KEY test-key") {
		t.Errorf("expected allowed env var OPENAI_API_KEY in %s", joined)
	}
	if strings.Contains(joined, "SSH_AUTH_SOCK") || strings.Contains(joined, "DBUS_SESSION_BUS_ADDRESS") {
		t.Errorf("blocked socket env vars leaked into bwrap args: %s", joined)
	}
}

func TestBuildBwrapArgs_RejectsObserve(t *testing.T) {
	baseDir := t.TempDir()
	layout, err := PrepareSandboxLayout("observe", baseDir, nil)
	if err != nil {
		t.Fatalf("PrepareSandboxLayout: %v", err)
	}
	defer layout.Cleanup()

	if _, err := BuildBwrapArgs(BwrapConfig{Profile: "observe", Layout: layout}, []string{"/bin/true"}); err == nil {
		t.Fatal("expected error for observe profile")
	}
}

func TestVerifyBwrapLoopback(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := VerifyBwrapLoopback(ctx)
	if err != nil {
		if strings.Contains(err.Error(), "Function not implemented") ||
			strings.Contains(err.Error(), "Operation not permitted") ||
			strings.Contains(err.Error(), "setting up uid map") {
			t.Skipf("userns/bwrap blocked by outer host/sandbox: %v", err)
		}
		t.Fatalf("VerifyBwrapLoopback: %v", err)
	}
}

func TestBuildBwrapArgs_WorkspaceSecretMasking(t *testing.T) {
	baseDir := t.TempDir()
	layout, err := PrepareSandboxLayout("balanced", baseDir, nil)
	if err != nil {
		t.Fatalf("PrepareSandboxLayout: %v", err)
	}
	defer layout.Cleanup()

	ws := t.TempDir()
	for _, name := range []string{".env", "tls.pem", "server.key", "id_ed25519", "main.go"} {
		if err := os.WriteFile(filepath.Join(ws, name), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	args, err := BuildBwrapArgs(BwrapConfig{
		Profile:              "balanced",
		Workspace:            ws,
		Layout:               layout,
		MaskWorkspaceSecrets: true,
	}, []string{"/bin/true"})
	if err != nil {
		t.Fatalf("BuildBwrapArgs: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, secret := range []string{".env", "tls.pem", "server.key", "id_ed25519"} {
		if !strings.Contains(joined, "--ro-bind /dev/null "+filepath.Join(ws, secret)) {
			t.Errorf("expected secret %s masked with /dev/null in %s", secret, joined)
		}
	}
	if strings.Contains(joined, "--ro-bind /dev/null "+filepath.Join(ws, "main.go")) {
		t.Errorf("main.go should not be masked")
	}
}
