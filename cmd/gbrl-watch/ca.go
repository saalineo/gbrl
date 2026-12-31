package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/local/gbrl/internal/egress"
)

func caCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: gbrl-watch ca <purge|init>")
		return 1
	}

	sub := args[0]
	rest := args[1:]

	fs := flag.NewFlagSet("gbrl-watch ca "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var caDir string
	fs.StringVar(&caDir, "dir", "", "CA directory (defaults to ~/.gbrl/ca)")
	if err := fs.Parse(rest); err != nil {
		return 1
	}

	switch sub {
	case "purge":
		if err := egress.PurgeCA(caDir); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch ca purge: %v\n", err)
			return 1
		}
		if caDir == "" {
			caDir = egress.DefaultCADir()
		}
		fmt.Fprintf(stdout, "purged local CA at %s\n", caDir)
		return 0
	case "init":
		if _, err := egress.LoadOrCreateCA(caDir); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch ca init: %v\n", err)
			return 1
		}
		if caDir == "" {
			caDir = egress.DefaultCADir()
		}
		fmt.Fprintf(stdout, "initialized local CA at %s\n", caDir)
		return 0
	default:
		fmt.Fprintf(stderr, "gbrl-watch ca: unknown action %q\n", sub)
		return 1
	}
}
