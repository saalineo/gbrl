package es

import (
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/detector"
	"github.com/local/gbrl/internal/interceptor"
)

func TestProcessTracker_AuditTokenPIDVersionAndReuse(t *testing.T) {
	pt := NewProcessTracker(100, 10)
	if !pt.IsTracked(100, 10) {
		t.Fatal("root (100, 10) should be tracked")
	}

	// Fork child (200, 20) from (100, 10).
	if !pt.OnFork(200, 20, 100, 10) {
		t.Fatal("child (200, 20) should be tracked")
	}
	// Grandchild (300, 30) from (200, 20).
	if !pt.OnFork(300, 30, 200, 20) {
		t.Fatal("grandchild (300, 30) should be tracked")
	}
	// Unrelated process must be rejected.
	if pt.OnFork(999, 1, 888, 1) {
		t.Fatal("unrelated process (999, 1) should not be tracked")
	}

	// Stale exit with wrong pidversion must NOT remove active (200, 20).
	if pt.OnExit(200, 999) {
		t.Fatal("stale exit with mismatched pidversion should be ignored")
	}
	if !pt.IsTracked(200, 20) {
		t.Fatal("(200, 20) should remain tracked after stale exit")
	}

	// Matching exit removes (200, 20).
	if !pt.OnExit(200, 20) {
		t.Fatal("matching exit should remove (200, 20)")
	}
	if pt.IsTracked(200, 20) {
		t.Fatal("(200, 20) should no longer be tracked")
	}
}

func TestDecodeRawEvent_AndSharedRuleReplay(t *testing.T) {
	pt := NewProcessTracker(100, 1)
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Fork child 200.
	forkRec, ok := DecodeRawEvent(RawEvent{
		EventType:        EventNotifyFork,
		PID:              200,
		PIDVersion:       2,
		PPID:             100,
		ParentPIDVersion: 1,
		Timestamp:        t0,
	}, pt)
	if !ok || forkRec.Engine != interceptor.EngineEndpointSecurity || forkRec.Type != "fork" {
		t.Fatalf("unexpected fork decode: ok=%v rec=%+v", ok, forkRec)
	}

	// Execve in child 200.
	execRec, ok := DecodeRawEvent(RawEvent{
		EventType:  EventNotifyExec,
		PID:        200,
		PIDVersion: 2,
		PPID:       100,
		Exe:        "/bin/zsh",
		Args:       []string{"zsh", "-c", "cat ~/.ssh/id_rsa"},
		Timestamp:  t0,
	}, pt)
	if !ok || execRec.Type != "execve" || execRec.Path != "/bin/zsh" {
		t.Fatalf("unexpected exec decode: ok=%v rec=%+v", ok, execRec)
	}

	// Open NetworkInterfaces.plist from child 200 -> classified by rules/classes.yaml.
	openRec, ok := DecodeRawEvent(RawEvent{
		EventType:  EventNotifyOpen,
		PID:        200,
		PIDVersion: 2,
		Timestamp:  t0,
		Path:       "/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist",
	}, pt)
	if !ok || openRec.Type != "openat" {
		t.Fatalf("unexpected open decode: ok=%v rec=%+v", ok, openRec)
	}

	clf, err := detector.LoadClassifier(filepath.Join("..", "..", "..", "rules", "classes.yaml"))
	if err != nil {
		t.Fatalf("LoadClassifier error: %v", err)
	}
	if got := clf.Classify(openRec); got != "network_if" {
		t.Fatalf("Classify(%q) = %q, want network_if", openRec.Path, got)
	}

	// Untracked PID must be filtered out.
	if _, ok := DecodeRawEvent(RawEvent{
		EventType:  EventNotifyOpen,
		PID:        555,
		PIDVersion: 1,
		Path:       "/Users/alice/.ssh/id_rsa",
	}, pt); ok {
		t.Fatal("untracked PID 555 should be filtered out")
	}
}

func TestAuthorizePeer_RejectsUnauthenticated(t *testing.T) {
	if err := AuthorizePeer(PeerCred{UID: 501, PID: 1234}, 501); err != nil {
		t.Fatalf("expected matching UID to pass, got %v", err)
	}
	if err := AuthorizePeer(PeerCred{UID: 0, PID: 1234}, 501); err != nil {
		t.Fatalf("expected root UID 0 to pass, got %v", err)
	}
	if err := AuthorizePeer(PeerCred{UID: 502, PID: 1234}, 501); !errors.Is(err, ErrUnauthenticatedPeer) {
		t.Fatalf("expected ErrUnauthenticatedPeer for wrong UID, got %v", err)
	}
	if err := AuthorizePeer(PeerCred{UID: 501, PID: 0}, 501); !errors.Is(err, ErrUnauthenticatedPeer) {
		t.Fatalf("expected ErrUnauthenticatedPeer for invalid PID, got %v", err)
	}
}

func TestServeConn_RejectsUnauthenticatedAndHandlesAuth(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "test-es.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer ln.Close()

	// 1) Unauthenticated peer is rejected immediately.
	errCh := make(chan error, 1)
	go func() {
		c, err := ln.AcceptUnix()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		errCh <- ServeConn(c, func(_ *net.UnixConn) (PeerCred, error) {
			return PeerCred{}, ErrUnauthenticatedPeer
		}, nil, nil)
	}()

	client1, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("DialUnix 1: %v", err)
	}
	_ = client1.Close()
	if err := <-errCh; !errors.Is(err, ErrUnauthenticatedPeer) {
		t.Fatalf("expected ErrUnauthenticatedPeer, got %v", err)
	}

	// 2) Authenticated peer streams event + receives AUTH_OPEN deny decision.
	var gotEvents []RawEvent
	go func() {
		c, err := ln.AcceptUnix()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		errCh <- ServeConn(
			c,
			func(_ *net.UnixConn) (PeerCred, error) {
				return PeerCred{UID: 501, PID: 42}, nil
			},
			func(ev RawEvent) {
				gotEvents = append(gotEvents, ev)
			},
			func(ev RawEvent) bool {
				return ev.Path != "/Users/alice/.ssh/id_rsa"
			},
		)
	}()

	client2, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("DialUnix 2: %v", err)
	}
	enc := json.NewEncoder(client2)
	if err := enc.Encode(RawEvent{
		EventType: EventAuthOpen,
		AuthID:    77,
		PID:       200,
		Path:      "/Users/alice/.ssh/id_rsa",
	}); err != nil {
		t.Fatalf("Encode: %v", err)
	}
	var resp AuthResponse
	if err := json.NewDecoder(client2).Decode(&resp); err != nil {
		t.Fatalf("Decode AuthResponse: %v", err)
	}
	_ = client2.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("ServeConn error: %v", err)
	}
	if resp.AuthID != 77 || resp.Allow {
		t.Fatalf("expected AuthID=77 Allow=false, got %+v", resp)
	}
	if len(gotEvents) != 1 || gotEvents[0].AuthID != 77 {
		t.Fatalf("expected 1 recorded event, got %+v", gotEvents)
	}
}

func TestDarwinCapabilities_SurfacesBlindSpots(t *testing.T) {
	caps := DarwinCapabilities()
	if caps.Level("proc") != capture.SignalFull {
		t.Fatalf("proc = %v, want full", caps.Level("proc"))
	}
	if caps.Level("fs") != capture.SignalFull {
		t.Fatalf("fs = %v, want full", caps.Level("fs"))
	}
	if caps.Level("net") != capture.SignalPartial {
		t.Fatalf("net = %v, want partial", caps.Level("net"))
	}
	if caps.Level("hardware_id") != capture.SignalPartial {
		t.Fatalf("hardware_id = %v, want partial", caps.Level("hardware_id"))
	}
	if caps.Level("sysctl") != capture.SignalBlind {
		t.Fatalf("sysctl = %v, want blind", caps.Level("sysctl"))
	}
}
