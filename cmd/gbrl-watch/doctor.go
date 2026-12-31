package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/local/gbrl/internal/capture"
	containlinux "github.com/local/gbrl/internal/contain/linux"
)

func doctorCmd(args []string, backend capture.Backend, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gbrl-watch doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		timeout time.Duration
		jsonOut bool
	)
	fs.DurationVar(&timeout, "timeout", 5*time.Second, "preflight check timeout")
	fs.BoolVar(&jsonOut, "json", false, "emit machine-readable JSON output")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	caps, err := backend.Preflight(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "gbrl-watch doctor: preflight failed: %v\n", err)
		return 1
	}
	preflight := containlinux.RunPreflight()
	smoke := runDoctorSmokeTests(ctx, backend)
	allChecks := append(preflight.Checks, smoke...)

	if jsonOut {
		payload := map[string]any{
			"capabilities":   caps,
			"kernel_version": preflight.KernelVersion,
			"checks":         allChecks,
		}
		if err := json.NewEncoder(stdout).Encode(payload); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch doctor: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "capabilities: %s\n", caps.String())
	for _, c := range allChecks {
		fmt.Fprintf(stdout, "[%s] %-16s %s\n", c.Status, c.Name, c.Detail)
	}
	return 0
}
