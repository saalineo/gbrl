//go:build linux && amd64

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"

	containlinux "github.com/local/gbrl/internal/contain/linux"
)

func initCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gbrl-watch __init", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var workDir string
	fs.StringVar(&workDir, "workdir", "", "working directory for target command")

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

	if err := containlinux.InstallTraceSeccomp(); err != nil {
		fmt.Fprintf(stderr, "gbrl-watch __init: %v\n", err)
		return 1
	}

	if err := syscall.Exec(targetPath, rest, os.Environ()); err != nil {
		fmt.Fprintf(stderr, "gbrl-watch __init: exec %q: %v\n", targetPath, err)
		return 1
	}
	return 0
}
