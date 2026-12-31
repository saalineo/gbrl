// Command gbrl-watch is the CLI entrypoint for running behavioral capture
// sessions, inspecting host capabilities, and reporting session telemetry.
//
// Usage:
//
//	gbrl-watch <subcommand> [flags] [args...]
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/local/gbrl/internal/capture"
)

type noopBackend struct{}

func (noopBackend) Preflight(_ context.Context) (capture.Capabilities, error) {
	return capture.Capabilities{
		"fs":   capture.SignalBlind,
		"net":  capture.SignalBlind,
		"proc": capture.SignalBlind,
	}, nil
}

func (noopBackend) Start(_ context.Context, _ capture.LaunchSpec) (capture.Session, error) {
	return nil, errors.New("no capture backend configured for this platform yet")
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			*s = append(*s, trimmed)
		}
	}
	return nil
}

func main() {
	os.Exit(runCLI(os.Args[1:], defaultBackend(), os.Stdout, os.Stderr))
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gbrl-watch <subcommand> [flags] [args...]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  run       Launch and monitor a command in a capture session")
	fmt.Fprintln(w, "  report    Summarize a recorded capture session JSON file")
	fmt.Fprintln(w, "  doctor    Check host capture capabilities and preflight status")
	fmt.Fprintln(w, "  profile   Inspect or validate watch profiles and taxonomy rules")
	fmt.Fprintln(w, "  logs      Manage retention, purging, and deletion of stored logs")
	fmt.Fprintln(w, "  ca        Manage the local Level 2 TLS inspection CA (init, purge)")
	fmt.Fprintln(w, "  __init    Internal target launch trampoline")
}

func runCLI(args []string, backend capture.Backend, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "run":
		return runCmd(rest, backend, nil, stdout, stderr)
	case "report":
		return reportCmd(rest, stdout, stderr)
	case "doctor":
		return doctorCmd(rest, backend, stdout, stderr)
	case "profile":
		return profileCmd(rest, stdout, stderr)
	case "logs":
		return logsCmd(rest, stdout, stderr)
	case "ca":
		return caCmd(rest, stdout, stderr)
	case "__init":
		return initCmd(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "gbrl-watch: unknown subcommand %q\n\n", sub)
		printUsage(stderr)
		return 1
	}
}
