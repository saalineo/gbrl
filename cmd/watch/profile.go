package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/local/gbrl/internal/detector"
)

func profileCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gbrl-watch profile", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		rulesPath string
		name      string
		jsonOut   bool
	)
	fs.StringVar(&rulesPath, "rules", "rules/classes.yaml", "path to resource class taxonomy YAML")
	fs.StringVar(&name, "name", "default", "profile name")
	fs.BoolVar(&jsonOut, "json", false, "emit machine-readable JSON output")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	if _, err := detector.LoadClassifier(rulesPath); err != nil {
		fmt.Fprintf(stderr, "gbrl-watch profile: %v\n", err)
		return 1
	}

	if jsonOut {
		if err := json.NewEncoder(stdout).Encode(map[string]any{
			"profile": name,
			"rules":   rulesPath,
			"valid":   true,
		}); err != nil {
			fmt.Fprintf(stderr, "gbrl-watch profile: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "profile: %s (rules: %s, valid: true)\n", name, rulesPath)
	return 0
}
