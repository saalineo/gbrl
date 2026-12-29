// Command gbrl-watch is the CLI entrypoint for running a capture.Backend
// session against a target command and reporting behavioral telemetry.
//
// Usage:
//
//	gbrl-watch [flags] <command> [args...]
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/session"
)

const defaultWatchTimeout = 10 * time.Second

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
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithBackend(args, noopBackend{}, nil, stdout, stderr)
}

func runWithBackend(
	args []string,
	backend capture.Backend,
	recorder interceptor.Recorder,
	stdout, stderr io.Writer,
) int {
	fs := flag.NewFlagSet("gbrl-watch", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		profile   string
		workDir   string
		timeout   time.Duration
		jsonOut   bool
		preflight bool
		decoys    stringSliceFlag
	)

	fs.StringVar(&profile, "profile", "default", "policy or watch profile name")
	fs.StringVar(&workDir, "workdir", "", "working directory for target command")
	fs.DurationVar(&timeout, "timeout", defaultWatchTimeout, "maximum watch duration")
	fs.BoolVar(&jsonOut, "json", false, "emit machine-readable JSON output")
	fs.BoolVar(&preflight, "preflight", false, "print backend capabilities and exit")
	fs.Var(&decoys, "decoy", "decoy file path (repeatable or comma-separated)")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if preflight {
		caps, err := backend.Preflight(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "gbrl-watch: preflight failed: %v\n", err)
			return 1
		}
		if jsonOut {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"capabilities": caps})
		} else {
			fmt.Fprintf(stdout, "capabilities: %s\n", caps.String())
		}
		return 0
	}

	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintln(stderr, "gbrl-watch: missing target command (use --preflight or pass <command> [args...])")
		return 1
	}

	spec := capture.LaunchSpec{
		Command: rest[0],
		Args:    rest[1:],
		WorkDir: workDir,
		Env:     os.Environ(),
		Profile: profile,
		Decoys:  decoys,
	}

	mgr := &session.Manager{
		Backend:  backend,
		Recorder: recorder,
	}
	sum, err := mgr.Run(ctx, spec)
	if err != nil {
		fmt.Fprintf(stderr, "gbrl-watch: %v\n", err)
		return 1
	}

	if jsonOut {
		if err := json.NewEncoder(stdout).Encode(sum); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "capabilities: %s\n", sum.Capabilities.String())
	fmt.Fprintf(stdout, "events: %d, lost: %d, duration: %s\n", len(sum.Events), sum.Lost, sum.Duration.Round(time.Millisecond))
	return 0
}
