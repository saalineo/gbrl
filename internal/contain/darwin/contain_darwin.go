//go:build darwin

package darwin

import (
	"fmt"
	"os"
	"os/exec"
)

// PrepareLaunch wraps targetCmd/targetArgs with sandbox-exec (Seatbelt) and,
// if cfg.SandboxUser exists on the host, runs it under that dedicated user.
func PrepareLaunch(cfg Config, targetCmd string, targetArgs []string) (string, []string, func(), error) {
	if cfg.HostHome == "" {
		if home, err := os.UserHomeDir(); err == nil {
			cfg.HostHome = home
		}
	}

	profile := BuildSeatbeltProfile(cfg)
	f, err := os.CreateTemp("", "gbrl-seatbelt-*.sb")
	if err != nil {
		return "", nil, nil, fmt.Errorf("contain/darwin: create seatbelt profile: %w", err)
	}
	profilePath := f.Name()
	if _, err := f.WriteString(profile); err != nil {
		_ = f.Close()
		_ = os.Remove(profilePath)
		return "", nil, nil, fmt.Errorf("contain/darwin: write seatbelt profile: %w", err)
	}
	_ = f.Close()

	cleanup := func() {
		_ = os.Remove(profilePath)
	}

	sbArgs := append([]string{"-f", profilePath, targetCmd}, targetArgs...)
	if cfg.SandboxUser != "" && userExists(cfg.SandboxUser) && os.Geteuid() == 0 {
		sudoArgs := append([]string{"-u", cfg.SandboxUser, "/usr/bin/sandbox-exec"}, sbArgs...)
		return "/usr/bin/sudo", sudoArgs, cleanup, nil
	}
	return "/usr/bin/sandbox-exec", sbArgs, cleanup, nil
}

func userExists(username string) bool {
	return exec.Command("/usr/bin/id", "-u", username).Run() == nil
}
