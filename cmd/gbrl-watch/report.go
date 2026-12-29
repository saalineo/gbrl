package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/local/gbrl/internal/session"
)

func reportCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gbrl-watch report", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		inPath  string
		jsonOut bool
	)
	fs.StringVar(&inPath, "in", "", "path to recorded session summary JSON")
	fs.BoolVar(&jsonOut, "json", false, "emit machine-readable JSON output")

	if err := fs.Parse(args); err != nil {
		return 1
	}
	if inPath == "" && fs.NArg() > 0 {
		inPath = fs.Arg(0)
	}
	if inPath == "" {
		fmt.Fprintln(stderr, "gbrl-watch report: missing input path (-in <file>)")
		return 1
	}

	data, err := os.ReadFile(inPath)
	if err != nil {
		fmt.Fprintf(stderr, "gbrl-watch report: %v\n", err)
		return 1
	}

	var sum session.Summary
	if err := json.Unmarshal(data, &sum); err != nil {
		fmt.Fprintf(stderr, "gbrl-watch report: parse summary: %v\n", err)
		return 1
	}

	if jsonOut {
		if err := json.NewEncoder(stdout).Encode(sum); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch report: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "capabilities: %s\n", sum.Capabilities.String())
	fmt.Fprintf(stdout, "events: %d, lost: %d, duration: %s\n", len(sum.Events), sum.Lost, sum.Duration.Round(time.Millisecond))
	return 0
}
