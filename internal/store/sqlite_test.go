package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
)

func TestStore_WriteBatchAndReportRoundtrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "watch.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%q) error = %v", dbPath, err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	}()

	now := time.Date(2026, 12, 30, 0, 25, 0, 0, time.UTC)
	ctx := context.Background()

	err = st.WriteBatch(ctx, Batch{
		Sessions: []SessionRecord{
			{
				ID:           "sess-1",
				Command:      "/usr/bin/agent",
				Profile:      "default",
				Capabilities: capture.Capabilities{"fs": capture.SignalFull, "net": capture.SignalPartial},
				Lost:         1,
				StartedAt:    now,
				EndedAt:      now.Add(2 * time.Second),
			},
		},
		Events: []interceptor.CallRecord{
			{
				SessionID:     "sess-1",
				Seq:           1,
				Timestamp:     now.Add(100 * time.Millisecond),
				Engine:        interceptor.EngineEBPF,
				Source:        "tracepoint/openat",
				PID:           100,
				PPID:          1,
				TID:           100,
				Comm:          "agent",
				Exe:           "/usr/bin/agent",
				ExeHash:       "sha256:abc",
				ResourceClass: "device_id",
				Type:          "SYS_OPENAT",
				Path:          "/etc/machine-id",
				Args:          []string{"agent", "--token=supersecret"},
				Decision:      interceptor.DecisionAllow,
				DryRun:        true,
			},
		},
		Flows: []FlowRecord{
			{
				SessionID: "sess-1",
				PID:       100,
				SrcAddr:   "127.0.0.1",
				DstAddr:   "93.184.216.34",
				DstPort:   443,
				Proto:     "tcp",
				BytesSent: 128,
				BytesRecv: 512,
				Timestamp: now.Add(200 * time.Millisecond),
			},
		},
		Findings: []FindingRecord{
			{
				SessionID:     "sess-1",
				RuleID:        "R-DEVID-01",
				Severity:      "medium",
				ResourceClass: "device_id",
				Title:         "Read machine-id",
				Detail:        "agent read /etc/machine-id",
				Timestamp:     now.Add(300 * time.Millisecond),
			},
		},
		Grants: []GrantRecord{
			{
				SessionID:     "sess-1",
				Subject:       "/usr/bin/agent",
				ResourceClass: "device_id",
				Action:        "allow_once",
				ExpiresAt:     now.Add(time.Hour),
				CreatedAt:     now,
			},
		},
	})
	if err != nil {
		t.Fatalf("WriteBatch() error = %v", err)
	}

	rep, err := st.BuildReport(ctx, "sess-1")
	if err != nil {
		t.Fatalf("BuildReport() error = %v", err)
	}

	if rep.Session.ID != "sess-1" || rep.Session.Lost != 1 || rep.Session.Capabilities.Level("fs") != capture.SignalFull {
		t.Fatalf("Session roundtrip mismatch: %+v", rep.Session)
	}
	if len(rep.Events) != 1 {
		t.Fatalf("Events len = %d, want 1", len(rep.Events))
	}
	ev := rep.Events[0]
	if ev.Type != "openat" || ev.ResourceClass != "device_id" || !ev.DryRun {
		t.Fatalf("Event roundtrip mismatch: %+v", ev)
	}
	if len(ev.RedactedArgv) != 2 || ev.RedactedArgv[1] != "--token=[REDACTED]" {
		t.Fatalf("RedactedArgv roundtrip mismatch: %v", ev.RedactedArgv)
	}
	if len(rep.Flows) != 1 || rep.Flows[0].DstPort != 443 || rep.Flows[0].BytesRecv != 512 {
		t.Fatalf("Flows roundtrip mismatch: %+v", rep.Flows)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].RuleID != "R-DEVID-01" {
		t.Fatalf("Findings roundtrip mismatch: %+v", rep.Findings)
	}
	if len(rep.Grants) != 1 || rep.Grants[0].Action != "allow_once" {
		t.Fatalf("Grants roundtrip mismatch: %+v", rep.Grants)
	}
}

func TestStore_PruneOlderThanAndDeleteSession(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "prune.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Now().UTC()
	oldTime := now.Add(-10 * 24 * time.Hour)

	if err := st.WriteBatch(ctx, Batch{
		Sessions: []SessionRecord{
			{ID: "old-sess", Command: "/bin/old", Profile: "default", StartedAt: oldTime},
			{ID: "new-sess", Command: "/bin/new", Profile: "default", StartedAt: now},
			{ID: "del-sess", Command: "/bin/del", Profile: "default", StartedAt: now},
		},
		Events: []interceptor.CallRecord{
			{SessionID: "old-sess", Seq: 1, Timestamp: oldTime, Type: "openat", Path: "/etc/hosts"},
			{SessionID: "new-sess", Seq: 1, Timestamp: now, Type: "openat", Path: "/tmp/ok"},
			{SessionID: "del-sess", Seq: 1, Timestamp: now, Type: "openat", Path: "/tmp/del"},
		},
	}); err != nil {
		t.Fatalf("WriteBatch() error = %v", err)
	}

	pruned, err := st.PruneOlderThan(ctx, 5)
	if err != nil {
		t.Fatalf("PruneOlderThan(5) error = %v", err)
	}
	if pruned != 1 {
		t.Fatalf("PruneOlderThan(5) = %d, want 1", pruned)
	}
	if _, err := st.GetSession(ctx, "old-sess"); err == nil {
		t.Fatal("expected old-sess to be pruned")
	}
	if evs, err := st.ListEvents(ctx, "old-sess"); err != nil || len(evs) != 0 {
		t.Fatalf("expected old-sess events to be pruned, got %d err=%v", len(evs), err)
	}

	if err := st.DeleteSession(ctx, "del-sess"); err != nil {
		t.Fatalf("DeleteSession(del-sess) error = %v", err)
	}
	if _, err := st.GetSession(ctx, "del-sess"); err == nil {
		t.Fatal("expected del-sess to be deleted")
	}
	if evs, err := st.ListEvents(ctx, "del-sess"); err != nil || len(evs) != 0 {
		t.Fatalf("expected del-sess events to be deleted, got %d err=%v", len(evs), err)
	}

	// new-sess must remain intact.
	if _, err := st.GetSession(ctx, "new-sess"); err != nil {
		t.Fatalf("expected new-sess to remain intact: %v", err)
	}
	if evs, err := st.ListEvents(ctx, "new-sess"); err != nil || len(evs) != 1 {
		t.Fatalf("expected 1 event for new-sess, got %d err=%v", len(evs), err)
	}
}
