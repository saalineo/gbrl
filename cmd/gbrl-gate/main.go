// Command gbrl-gate is the 1-click CLI entrypoint for the GBRL behavioral
// security gate. It auto-detects the plugin format (WASM, ELF, or shebang
// script), runs it inside an ephemeral zero-side-effect sandbox, prints a
// Behavioral Nutrition Label (or JSON report), optionally executes an install
// command on PASS (or after [y/N] confirmation on WARN), and exits with a
// deterministic gate code (0=PASS, 2=WARN, 3=BLOCK, 1=error).
//
// Usage:
//
//	gbrl-gate [flags] <plugin> [args...]
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/local/gbrl/internal/gate"
	"github.com/local/gbrl/internal/policy"
)

const defaultGateTimeout = 5 * time.Second

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gbrl-gate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		policyPath   string
		manifestPath string
		profile      string
		strict       bool
		minScore     int
		timeout      time.Duration
		jsonOut      bool
		noColor      bool
		ascii        bool
		noNamespaces bool
		installCmd   string
		reportDir    string
	)

	fs.StringVar(&policyPath, "policy", "", "path to YAML policy file")
	fs.StringVar(&manifestPath, "manifest", "", "path to YAML/JSON plugin capability manifest")
	fs.StringVar(&profile, "profile", "", "trust score threshold profile (e.g. default, strict, permissive)")
	fs.BoolVar(&strict, "strict", false, "use the strict trust score threshold profile")
	fs.IntVar(&minScore, "min-score", 0, "minimum trust score required to PASS (1-100)")
	fs.DurationVar(&timeout, "timeout", defaultGateTimeout, "maximum sandbox probe duration")
	fs.BoolVar(&jsonOut, "json", false, "emit machine-readable JSON output")
	fs.BoolVar(&noColor, "no-color", false, "disable ANSI color output")
	fs.BoolVar(&ascii, "ascii", false, "use ASCII box-drawing characters instead of Unicode")
	fs.BoolVar(&noNamespaces, "no-namespaces", false, "disable Linux namespace isolation for native probes")
	fs.StringVar(&installCmd, "install-cmd", "", "command to run if the gate passes (or prompts [y/N] on WARN)")
	fs.StringVar(&reportDir, "report-dir", "", "directory for forensic audit bundles on BLOCK or critical violation (default ~/.gbrl/reports)")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: gbrl-gate [flags] <plugin> [args...]\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return gate.ExitError
	}

	posArgs := fs.Args()
	if len(posArgs) < 1 {
		fs.Usage()
		return gate.ExitError
	}

	if timeout <= 0 {
		fmt.Fprintf(stderr, "gbrl-gate: --timeout must be positive (got %v)\n", timeout)
		return gate.ExitError
	}
	if minScore < 0 || minScore > 100 {
		fmt.Fprintf(stderr, "gbrl-gate: --min-score must be between 0 and 100 (got %d)\n", minScore)
		return gate.ExitError
	}

	var pol *policy.Policy
	if policyPath != "" {
		var err error
		pol, err = policy.Load(policyPath)
		if err != nil {
			fmt.Fprintf(stderr, "gbrl-gate: load policy: %v\n", err)
			return gate.ExitError
		}
	}

	var manifest *gate.PluginManifest
	if manifestPath != "" {
		var err error
		manifest, err = gate.LoadManifest(manifestPath)
		if err != nil {
			fmt.Fprintf(stderr, "gbrl-gate: load manifest: %v\n", err)
			return gate.ExitError
		}
	}

	pluginPath := posArgs[0]
	pluginArgs := posArgs[1:]

	runner := gate.NewRunner(gate.Config{
		Timeout:           timeout,
		Policy:            pol,
		DisableNamespaces: noNamespaces,
	})

	res, err := runner.Run(context.Background(), pluginPath, pluginArgs...)
	if err != nil {
		fmt.Fprintf(stderr, "gbrl-gate: %v\n", err)
		return gate.ExitError
	}

	labelOpts := gate.LabelOptions{
		Manifest: manifest,
		Score: gate.ScoreOptions{
			Profile:  profile,
			Strict:   strict,
			MinScore: minScore,
			Policy:   pol,
		},
	}
	renderOpts := gate.RenderOptions{
		JSON:    jsonOut,
		NoColor: noColor,
		ASCII:   ascii,
	}

	label, err := res.NutritionLabel(labelOpts)
	if err != nil {
		fmt.Fprintf(stderr, "gbrl-gate: score report: %v\n", err)
		return gate.ExitError
	}

	var forensicPath string
	if gate.ShouldSaveForensicBundle(label, res) {
		savedPath, saveErr := gate.SaveForensicBundle(reportDir, label, res)
		if saveErr != nil {
			fmt.Fprintf(stderr, "gbrl-gate: save forensic bundle: %v\n", saveErr)
		} else {
			forensicPath = savedPath
			renderOpts.ForensicReportPath = savedPath
		}
	}

	if err := gate.Render(stdout, label, res, renderOpts); err != nil {
		fmt.Fprintf(stderr, "gbrl-gate: render report: %v\n", err)
		return gate.ExitError
	}

	if !jsonOut && forensicPath != "" {
		fmt.Fprintf(stdout, "Forensic report saved to: %s\n", forensicPath)
	}

	exitCode := label.ExitCode()

	if installCmd == "" {
		return exitCode
	}

	return handleInstallCmd(
		context.Background(),
		installCmd,
		label.Trust.Verdict,
		label.Trust.Score,
		stdin,
		stdout,
		stderr,
	)
}

func handleInstallCmd(
	ctx context.Context,
	installCmd string,
	verdict gate.Verdict,
	score int,
	stdin io.Reader,
	stdout, stderr io.Writer,
) int {
	switch verdict {
	case gate.VerdictPass:
		return runShellCommand(ctx, installCmd, stdin, stdout, stderr)

	case gate.VerdictWarn:
		fmt.Fprintf(stderr, "Gate verdict is WARN (score %d/100). Proceed with install command? [y/N]: ", score)
		reader := bufio.NewReader(stdin)
		line, err := reader.ReadString('\n')
		answer := strings.ToLower(strings.TrimSpace(line))
		if (err != nil && !errors.Is(err, io.EOF)) || (answer != "y" && answer != "yes") {
			fmt.Fprintln(stderr, "Install aborted.")
			return gate.ExitWarn
		}
		return runShellCommand(ctx, installCmd, stdin, stdout, stderr)

	default:
		fmt.Fprintf(stderr, "Gate verdict is %s; install command will not be executed.\n", verdict)
		return gate.ExitCodeForVerdict(verdict)
	}
}

func runShellCommand(
	ctx context.Context,
	command string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) int {
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(stderr, "gbrl-gate: install command failed: %v\n", err)
		return gate.ExitError
	}
	return gate.ExitPass
}
