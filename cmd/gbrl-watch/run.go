package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/session"
)

const defaultWatchTimeout = 10 * time.Second

func runCmd(
	args []string,
	backend capture.Backend,
	recorder interceptor.Recorder,
	stdout, stderr io.Writer,
) int {
	fs := flag.NewFlagSet("gbrl-watch run", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		profile string
		workDir string
		timeout time.Duration
		jsonOut bool
		decoys  stringSliceFlag
	)

	fs.StringVar(&profile, "profile", "default", "policy or watch profile name")
	fs.StringVar(&workDir, "workdir", "", "working directory for target command")
	fs.DurationVar(&timeout, "timeout", defaultWatchTimeout, "maximum watch duration")
	fs.BoolVar(&jsonOut, "json", false, "emit machine-readable JSON output")
	fs.Var(&decoys, "decoy", "decoy file path (repeatable or comma-separated)")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintln(stderr, "gbrl-watch run: missing target command (<command> [args...])")
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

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
		fmt.Fprintf(stderr, "gbrl-watch run: %v\n", err)
		return 1
	}

	if jsonOut {
		if err := json.NewEncoder(stdout).Encode(sum); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch run: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "capabilities: %s\n", sum.Capabilities.String())
	fmt.Fprintf(stdout, "events: %d, lost: %d, duration: %s\n", len(sum.Events), sum.Lost, sum.Duration.Round(time.Millisecond))
	return 0
}
