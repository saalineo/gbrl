//go:build linux

package linux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// BwrapConfig describes the bubblewrap sandbox parameters for balanced and
// strict containment profiles.
type BwrapConfig struct {
	Profile              string
	Workspace            string
	Layout               *SandboxLayout
	AllowNet             bool
	AllowPathsRO         []string
	AllowPathsRW         []string
	AllowedEnv           map[string]string
	SelfExe              string
	TargetExe            string
	MaskWorkspaceSecrets bool
	ProxySocket          string
}

// BuildBwrapArgs constructs the bubblewrap CLI arguments for balanced or strict
// profiles. It never binds /sys and isolates /etc and $HOME using Layout.
func BuildBwrapArgs(cfg BwrapConfig, command []string) ([]string, error) {
	switch cfg.Profile {
	case "balanced", "strict":
	default:
		return nil, fmt.Errorf("bwrap: unsupported containment profile %q (want balanced or strict)", cfg.Profile)
	}
	if cfg.Layout == nil {
		return nil, errors.New("bwrap: sandbox layout is required")
	}
	if len(command) == 0 {
		return nil, errors.New("bwrap: target command is required")
	}

	args := []string{
		"--die-with-parent",
		"--clearenv",
		"--unshare-user",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
	}
	if !cfg.AllowNet {
		args = append(args, "--unshare-net")
	}
	if cfg.Layout.Identity.Hostname != "" {
		args = append(args, "--hostname", cfg.Layout.Identity.Hostname)
	}

	// Base OS runtime: RO /usr and symlinks for /bin, /lib, /lib64. Do not bind /sys.
	args = append(args,
		"--ro-bind", "/usr", "/usr",
		"--symlink", "usr/bin", "/bin",
		"--symlink", "usr/lib", "/lib",
	)
	if _, err := os.Stat("/usr/lib64"); err == nil {
		args = append(args, "--symlink", "usr/lib64", "/lib64")
	} else if _, err := os.Stat("/lib64"); err == nil {
		args = append(args, "--ro-bind", "/lib64", "/lib64")
	}

	args = append(args,
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--ro-bind", cfg.Layout.EtcDir, "/etc",
	)
	if cfg.Layout.HostAlternatives {
		args = append(args, "--ro-bind", "/etc/alternatives", "/etc/alternatives")
	}

	args = append(args, "--bind", cfg.Layout.HomeDir, defaultSandboxHome)

	var absWorkspace string
	if cfg.Workspace != "" {
		abs, err := filepath.Abs(cfg.Workspace)
		if err != nil {
			return nil, fmt.Errorf("bwrap: resolve workspace %q: %w", cfg.Workspace, err)
		}
		absWorkspace = abs
		args = append(args, "--bind", absWorkspace, absWorkspace)
		args = append(args, "--chdir", absWorkspace)

		if cfg.MaskWorkspaceSecrets {
			secrets, err := FindWorkspaceSecrets(absWorkspace)
			if err != nil {
				return nil, fmt.Errorf("bwrap: scan workspace secrets: %w", err)
			}
			for _, secPath := range secrets {
				args = append(args, "--ro-bind", "/dev/null", secPath)
			}
		}
	}

	if cfg.ProxySocket != "" {
		args = append(args, "--dir", "/run/gbrl", "--bind", cfg.ProxySocket, "/run/gbrl/proxy.sock")
	}

	seenRO := make(map[string]struct{})
	addRO := func(p string) {
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if _, dup := seenRO[clean]; dup {
			return
		}
		seenRO[clean] = struct{}{}
		args = append(args, "--ro-bind", clean, clean)
	}

	for _, p := range cfg.AllowPathsRO {
		addRO(p)
	}
	for _, p := range cfg.AllowPathsRW {
		if p != "" {
			clean := filepath.Clean(p)
			args = append(args, "--bind", clean, clean)
		}
	}

	// Ensure gbrl-watch (__init) and the target binary are reachable inside the
	// mount namespace when they reside outside /usr and the workspace.
	for _, exe := range []string{cfg.SelfExe, cfg.TargetExe} {
		if exe == "" || !filepath.IsAbs(exe) {
			continue
		}
		if !isUnderDir(exe, "/usr") && (absWorkspace == "" || !isUnderDir(exe, absWorkspace)) {
			addRO(exe)
		}
	}

	// Seed clean environment.
	args = append(args,
		"--setenv", "HOME", defaultSandboxHome,
		"--setenv", "USER", cfg.Layout.Identity.Username,
		"--setenv", "LOGNAME", cfg.Layout.Identity.Username,
		"--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
		"--setenv", "TERM", "xterm-256color",
		"--setenv", "TMPDIR", "/tmp",
	)

	if len(cfg.AllowedEnv) > 0 {
		keys := make([]string, 0, len(cfg.AllowedEnv))
		for k := range cfg.AllowedEnv {
			if k == "" || k == "SSH_AUTH_SOCK" || k == "DBUS_SESSION_BUS_ADDRESS" {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			args = append(args, "--setenv", k, cfg.AllowedEnv[k])
		}
	}

	args = append(args, "--")
	args = append(args, command...)
	return args, nil
}

// VerifyBwrapLoopback runs a minimal bwrap invocation with --unshare-net and
// verifies that the loopback interface (lo) is present inside the network
// namespace.
func VerifyBwrapLoopback(ctx context.Context) error {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		return fmt.Errorf("bwrap not found: %w", err)
	}
	doctorBase, err := os.MkdirTemp("", "gbrl-doctor-*")
	if err != nil {
		return fmt.Errorf("bwrap doctor mkdtemp: %w", err)
	}
	defer os.RemoveAll(doctorBase)

	layout, err := PrepareSandboxLayout("doctor", doctorBase, nil)
	if err != nil {
		return err
	}
	defer layout.Cleanup()

	args, err := BuildBwrapArgs(BwrapConfig{
		Profile: "strict",
		Layout:  layout,
	}, []string{"/bin/sh", "-c", "cat /proc/net/dev"})
	if err != nil {
		return err
	}

	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, bwrapPath, args...)
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("bwrap loopback check failed: %w (%s)", err, strings.TrimSpace(out.String()))
	}
	if !strings.Contains(out.String(), "lo:") {
		return fmt.Errorf("bwrap --unshare-net missing lo interface in /proc/net/dev:\n%s", out.String())
	}
	return nil
}

func isUnderDir(path, dir string) bool {
	cleanPath := filepath.Clean(path)
	cleanDir := filepath.Clean(dir)
	return cleanPath == cleanDir || strings.HasPrefix(cleanPath, cleanDir+string(filepath.Separator))
}

// FindWorkspaceSecrets returns absolute paths to sensitive files (.env, .env.*,
// *.pem, *.key, id_*) inside workspace so they can be masked in balanced/strict mode.
func FindWorkspaceSecrets(workspace string) ([]string, error) {
	var secrets []string
	err := filepath.WalkDir(workspace, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if isWorkspaceSecretName(name) {
			secrets = append(secrets, path)
		}
		return nil
	})
	sort.Strings(secrets)
	return secrets, err
}

func isWorkspaceSecretName(name string) bool {
	if name == ".env" || strings.HasPrefix(name, ".env.") {
		return true
	}
	if strings.HasSuffix(name, ".pem") || strings.HasSuffix(name, ".key") {
		return true
	}
	if strings.HasPrefix(name, "id_") {
		return true
	}
	return false
}
