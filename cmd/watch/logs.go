package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/local/gbrl/internal/store"
)

func logsCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "purge" {
		return logsPurgeCmd(args[1:], stdout, stderr)
	}

	fs := flag.NewFlagSet("gbrl-watch logs", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dbPath   string
		deleteID string
		jsonOut  bool
	)
	fs.StringVar(&dbPath, "db", "gbrl-watch.db", "path to SQLite store database")
	fs.StringVar(&deleteID, "delete", "", "delete all records for the specified session ID")
	fs.BoolVar(&jsonOut, "json", false, "emit machine-readable JSON output")

	if err := fs.Parse(args); err != nil {
		return 1
	}
	if deleteID == "" {
		fmt.Fprintln(stderr, "gbrl-watch logs: use 'logs purge -days N' or 'logs --delete <session-id>'")
		return 1
	}

	st, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "gbrl-watch logs: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := st.DeleteSession(ctx, deleteID); err != nil {
		fmt.Fprintf(stderr, "gbrl-watch logs: %v\n", err)
		return 1
	}

	if jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"deleted": store.EscapeTerminal(deleteID)})
		return 0
	}
	fmt.Fprintf(stdout, "deleted session %s\n", store.EscapeTerminal(deleteID))
	return 0
}

func logsPurgeCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gbrl-watch logs purge", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dbPath  string
		days    int
		jsonOut bool
	)
	fs.StringVar(&dbPath, "db", "gbrl-watch.db", "path to SQLite store database")
	fs.IntVar(&days, "days", 30, "delete sessions older than N days")
	fs.BoolVar(&jsonOut, "json", false, "emit machine-readable JSON output")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	st, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "gbrl-watch logs purge: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pruned, err := st.PruneOlderThan(ctx, days)
	if err != nil {
		fmt.Fprintf(stderr, "gbrl-watch logs purge: %v\n", err)
		return 1
	}

	if jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"pruned_sessions": pruned, "older_than_days": days})
		return 0
	}
	fmt.Fprintf(stdout, "pruned %d session(s) older than %d day(s)\n", pruned, days)
	return 0
}
