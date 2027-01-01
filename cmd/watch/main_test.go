package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/session"
	"github.com/local/gbrl/internal/store"
)

type mockSession struct {
	events chan interceptor.CallRecord
	lost   uint64
}

func (m *mockSession) Events() <-chan interceptor.CallRecord { return m.events }
func (m *mockSession) Lost() uint64                         { return m.lost }
func (m *mockSession) Stop(_ context.Context) error         { return nil }

type mockBackend struct {
	caps capture.Capabilities
	recs []interceptor.CallRecord
}

func (b *mockBackend) Preflight(_ context.Context) (capture.Capabilities, error) {
	return b.caps, nil
}

func (b *mockBackend) Start(_ context.Context, _ capture.LaunchSpec) (capture.Session, error) {
	ch := make(chan interceptor.CallRecord, len(b.recs))
	for _, r := range b.recs {
		ch <- r
	}
	close(ch)
	return &mockSession{events: ch}, nil
}

func TestHelpListsAllSubcommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"--help"}, noopBackend{}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	out := stdout.String()
	for _, sub := range []string{"run", "report", "doctor", "profile", "__init"} {
		if !strings.Contains(out, sub) {
			t.Errorf("--help output missing subcommand %q:\n%s", sub, out)
		}
	}
}

func TestDoctorSubcommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"doctor"}, noopBackend{}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "fs=blind") {
		t.Fatalf("unexpected doctor output: %q", stdout.String())
	}
}

func TestRunSubcommand_JSON(t *testing.T) {
	backend := &mockBackend{
		caps: capture.Capabilities{"fs": capture.SignalFull, "net": capture.SignalPartial},
		recs: []interceptor.CallRecord{
			{Type: "SYS_OPENAT", Path: "/tmp/decoy.txt"},
		},
	}

	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"run", "-json", "-db", "", "-decoy", "/tmp/decoy.txt", "/bin/echo", "hi"}, backend, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}

	var sum session.Summary
	if err := json.Unmarshal(stdout.Bytes(), &sum); err != nil {
		t.Fatalf("unmarshal json: %v\nraw: %s", err, stdout.String())
	}
	if len(sum.Events) != 1 || sum.Events[0].Type != "openat" {
		t.Fatalf("unexpected summary events: %+v", sum.Events)
	}
}

func TestReportAndProfileSubcommands(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "session.json")
	payload, err := json.Marshal(session.Summary{
		Capabilities: capture.Capabilities{"fs": capture.SignalFull},
		Events:       []interceptor.CallRecord{{Type: "openat", Path: "/tmp/a"}},
		Lost:         2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reportPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"report", "-in", reportPath}, noopBackend{}, &stdout, &stderr); code != 0 {
		t.Fatalf("report exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "events: 1, lost: 2") {
		t.Fatalf("unexpected report output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	rulesPath := filepath.Join("..", "..", "rules", "classes.yaml")
	if code := runCLI([]string{"profile", "-rules", rulesPath}, noopBackend{}, &stdout, &stderr); code != 0 {
		t.Fatalf("profile exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "valid: true") {
		t.Fatalf("unexpected profile output: %q", stdout.String())
	}
}

func TestUnknownSubcommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"nope"}, noopBackend{}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
}

func TestLogsPurgeAndDeleteSubcommands(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "logs.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WriteBatch(context.Background(), store.Batch{
		Sessions: []store.SessionRecord{
			{ID: "s-del", Command: "/bin/true", Profile: "default"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	st.Close()

	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"logs", "--delete", "s-del", "-db", dbPath}, noopBackend{}, &stdout, &stderr); code != 0 {
		t.Fatalf("logs --delete exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "deleted session s-del") {
		t.Fatalf("unexpected delete output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"logs", "purge", "-days", "7", "-db", dbPath}, noopBackend{}, &stdout, &stderr); code != 0 {
		t.Fatalf("logs purge exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "pruned 0 session(s)") {
		t.Fatalf("unexpected purge output: %q", stdout.String())
	}
}
