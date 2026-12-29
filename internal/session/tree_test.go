package session

import (
	"testing"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
)

func TestProcessTree_ThreeLevelInheritance(t *testing.T) {
	tree := NewProcessTree()
	t0 := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	// Level 1: root agent process
	root := tree.RegisterRoot(100, t0, "/usr/bin/agent", []string{"agent", "--token=secret"}, AttributionAgent)
	if root.Attribution != AttributionAgent {
		t.Fatalf("root Attribution = %q, want %q", root.Attribution, AttributionAgent)
	}
	if len(root.Argv) != 2 || root.Argv[1] != "--token=[REDACTED]" {
		t.Fatalf("root Argv not redacted: %v", root.Argv)
	}

	// Level 2: forked tool child inherits agent attribution
	t1 := t0.Add(10 * time.Millisecond)
	child := tree.Fork(100, t0, 200, t1, "/bin/sh", []string{"sh", "-c", "go test"})
	if child.Attribution != AttributionAgent || child.PPID != 100 {
		t.Fatalf("level-2 child = %+v, want PPID=100 Attribution=agent", child)
	}

	// Reclassify level-2 as a tool; level-3 grandchild forked from it inherits tool.
	if !tree.SetAttribution(200, t1, AttributionTool) {
		t.Fatal("SetAttribution(200) returned false")
	}

	t2 := t0.Add(20 * time.Millisecond)
	grandchild := tree.Observe(interceptor.CallRecord{
		PID:       300,
		PPID:      200,
		StartTime: t2,
		Exe:       "/usr/bin/go",
		Args:      []string{"go", "test", "./..."},
		Type:      "execve",
	})
	if grandchild.Attribution != AttributionTool {
		t.Fatalf("level-3 grandchild Attribution = %q, want %q", grandchild.Attribution, AttributionTool)
	}
	if grandchild.PPID != 200 {
		t.Fatalf("level-3 grandchild PPID = %d, want 200", grandchild.PPID)
	}

	// Also verify project_code attribution propagates on fork.
	t3 := t0.Add(30 * time.Millisecond)
	if !tree.SetAttribution(300, t2, AttributionProjectCode) {
		t.Fatal("SetAttribution(300) returned false")
	}
	greatGrandchild := tree.Fork(300, t2, 400, t3, "/tmp/test.bin", nil)
	if greatGrandchild.Attribution != AttributionProjectCode {
		t.Fatalf("level-4 Attribution = %q, want %q", greatGrandchild.Attribution, AttributionProjectCode)
	}
}

func TestProcessTree_PIDReuseKeyedByStartTime(t *testing.T) {
	tree := NewProcessTree()
	t1 := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(5 * time.Second)

	tree.RegisterRoot(100, t1, "/usr/bin/agent", nil, AttributionAgent)
	tree.Fork(100, t1, 500, t1, "/usr/bin/first", nil)
	tree.SetAttribution(500, t1, AttributionTool)

	// PID 500 is reused later with a different StartTime and different parent.
	tree.RegisterRoot(101, t2, "/usr/bin/proj", nil, AttributionProjectCode)
	second := tree.Fork(101, t2, 500, t2, "/usr/bin/second", nil)

	if tree.Len() != 4 {
		t.Fatalf("tree.Len() = %d, want 4 distinct (PID, StartTime) nodes", tree.Len())
	}

	orig, ok := tree.Get(500, t1)
	if !ok {
		t.Fatal("expected original (500, t1) node to remain in tree")
	}
	if orig.Exe != "/usr/bin/first" || orig.Attribution != AttributionTool {
		t.Fatalf("original node overwritten: %+v", orig)
	}

	if second.Exe != "/usr/bin/second" || second.Attribution != AttributionProjectCode {
		t.Fatalf("reused PID node mismatch: %+v", second)
	}

	latest, ok := tree.LookupPID(500)
	if !ok || !latest.StartTime.Equal(t2) {
		t.Fatalf("LookupPID(500) = %+v, want StartTime %v", latest, t2)
	}
}

func TestSession_RecordStampsIDAndTracksTree(t *testing.T) {
	sess := New("sess-42", capture.LaunchSpec{Command: "/bin/echo"})
	norm, node := sess.Record(interceptor.CallRecord{
		PID:       77,
		PPID:      1,
		StartTime: time.Now().UTC(),
		Exe:       "/bin/echo",
		Type:      "SYS_EXECVE",
		Args:      []string{"echo", "API_KEY=secret123"},
	})

	if norm.SessionID != "sess-42" {
		t.Fatalf("SessionID = %q, want sess-42", norm.SessionID)
	}
	if norm.Type != "execve" {
		t.Fatalf("Type = %q, want execve", norm.Type)
	}
	if node.PID != 77 || len(node.Argv) != 2 || node.Argv[1] != "API_KEY=[REDACTED]" {
		t.Fatalf("unexpected ProcessNode: %+v", node)
	}
}
