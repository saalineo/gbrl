package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/session"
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

func TestRunWithBackend_Preflight(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-preflight"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "fs=blind") {
		t.Fatalf("unexpected preflight output: %q", stdout.String())
	}
}

func TestRunWithBackend_JSONSession(t *testing.T) {
	backend := &mockBackend{
		caps: capture.Capabilities{"fs": capture.SignalFull, "net": capture.SignalPartial},
		recs: []interceptor.CallRecord{
			{Type: "SYS_OPENAT", Path: "/tmp/decoy.txt"},
		},
	}

	var stdout, stderr bytes.Buffer
	code := runWithBackend([]string{"-json", "-decoy", "/tmp/decoy.txt", "/bin/echo", "hi"}, backend, nil, &stdout, &stderr)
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

func TestRun_MissingCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
}
