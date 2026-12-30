package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/local/gbrl/internal/session"
	"github.com/local/gbrl/internal/store"
)

func reportCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gbrl-watch report", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		inPath  string
		dbPath  string
		jsonOut bool
	)
	fs.StringVar(&inPath, "in", "", "path to recorded session summary JSON")
	fs.StringVar(&dbPath, "db", "gbrl-watch.db", "path to SQLite store database")
	fs.BoolVar(&jsonOut, "json", false, "emit machine-readable JSON output")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	var rep store.SessionReport
	if inPath != "" {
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
		rep = store.SessionReport{
			Session: store.SessionRecord{
				Capabilities: sum.Capabilities,
				Lost:         sum.Lost,
				StartedAt:    time.Now().UTC(),
				EndedAt:      time.Now().UTC().Add(sum.Duration),
			},
			Events: sum.Events,
		}
	} else {
		if fs.NArg() == 0 {
			fmt.Fprintln(stderr, "gbrl-watch report: missing <session-id> or -in <file>")
			return 1
		}
		sessionID := fs.Arg(0)
		st, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(stderr, "gbrl-watch report: %v\n", err)
			return 1
		}
		defer st.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		rep, err = st.BuildReport(ctx, sessionID)
		if err != nil {
			fmt.Fprintf(stderr, "gbrl-watch report: %v\n", err)
			return 1
		}
	}

	rendered := store.BuildRenderedReport(rep)
	if jsonOut {
		if err := store.RenderReportJSON(stdout, rendered); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch report: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprint(stdout, store.RenderReportText(rendered))
	return 0
}
