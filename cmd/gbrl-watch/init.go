package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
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

	cmd := exec.Command(rest[0], rest[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(stderr, "gbrl-watch __init: %v\n", err)
		return 1
	}
	return 0
}
