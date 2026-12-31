package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/local/gbrl/internal/capture"
)

// DoctorCheck represents a single OS-agnostic diagnostic check in doctor.
type DoctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// DoctorReport aggregates capabilities and platform checks.
type DoctorReport struct {
	Capabilities  capture.Capabilities `json:"capabilities"`
	KernelVersion string               `json:"kernel_version,omitempty"`
	Checks        []DoctorCheck        `json:"checks"`
}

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

	kv, checks := runPlatformDoctor(ctx, backend)

	if jsonOut {
		payload := DoctorReport{
			Capabilities:  caps,
			KernelVersion: kv,
			Checks:        checks,
		}
		if err := json.NewEncoder(stdout).Encode(payload); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch doctor: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "capabilities: %s\n", caps.String())
	for _, c := range checks {
		fmt.Fprintf(stdout, "[%s] %-16s %s\n", c.Status, c.Name, c.Detail)
	}
	return 0
}
