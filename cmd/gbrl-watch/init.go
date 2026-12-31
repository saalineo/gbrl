//go:build linux && amd64

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"

	containlinux "github.com/local/gbrl/internal/contain/linux"
	"github.com/local/gbrl/internal/egress"
)

func initCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gbrl-watch __init", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		workDir      string
		homeDir      string
		roList       string
		rwList       string
		proxySock    string
		enforce      bool
		useLandlock  bool
		blockSeccomp bool
	)
	fs.StringVar(&workDir, "workdir", "", "working directory for target command")
	fs.StringVar(&homeDir, "home", "", "sandbox home directory for Landlock RW rule")
	fs.StringVar(&roList, "ro", "", "comma-separated extra read-only paths for Landlock")
	fs.StringVar(&rwList, "rw", "", "comma-separated extra read-write paths for Landlock")
	fs.StringVar(&proxySock, "proxy-sock", "", "Unix socket path for 127.0.0.1:3128 egress forwarder")
	fs.BoolVar(&enforce, "enforce", false, "fail closed if containment primitives fail to apply")
	fs.BoolVar(&useLandlock, "landlock", false, "apply Landlock filesystem restrictions before exec")
	fs.BoolVar(&blockSeccomp, "block-seccomp", false, "install standalone blocking seccomp filter instead of trace filter")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintln(stderr, "gbrl-watch __init: missing target command")
		return 1
	}

	if workDir != "" {
		if err := os.Chdir(workDir); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch __init: chdir %q: %v\n", workDir, err)
			return 1
		}
	}

	targetPath, err := exec.LookPath(rest[0])
	if err != nil {
		fmt.Fprintf(stderr, "gbrl-watch __init: lookup %q: %v\n", rest[0], err)
		return 1
	}

	if useLandlock || enforce {
		llCfg := containlinux.LandlockConfig{
			Workspace: workDir,
			HomeDir:   homeDir,
			ROPaths:   splitCSV(roList),
			RWPaths:   splitCSV(rwList),
			Enforce:   enforce,
		}
		if err := containlinux.ApplyLandlock(llCfg); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch __init: %v\n", err)
			return 1
		}
	}

	if blockSeccomp {
		if err := containlinux.InstallBlockSeccomp(); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch __init: %v\n", err)
			return 1
		}
	} else {
		if err := containlinux.InstallTraceSeccomp(); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch __init: %v\n", err)
			return 1
		}
	}

	if proxySock != "" {
		fwd, fwdErr := egress.StartForwarder(egress.DefaultForwarderAddr, proxySock)
		if fwdErr != nil {
			fmt.Fprintf(stderr, "gbrl-watch __init: %v\n", fwdErr)
			return 1
		}
		defer fwd.Close()

		for k, v := range egress.ProxyEnv(fwd.Addr()) {
			_ = os.Setenv(k, v)
		}

		cmd := exec.Command(targetPath, rest[1:]...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		if err := cmd.Run(); err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				return exitErr.ExitCode()
			}
			fmt.Fprintf(stderr, "gbrl-watch __init: run %q: %v\n", targetPath, err)
			return 1
		}
		return 0
	}

	if err := syscall.Exec(targetPath, rest, os.Environ()); err != nil {
		fmt.Fprintf(stderr, "gbrl-watch __init: exec %q: %v\n", targetPath, err)
		return 1
	}
	return 0
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
