package session

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
)

type fakeSession struct {
	events  chan interceptor.CallRecord
	lost    uint64
	stopped bool
	stopErr error
}

func (f *fakeSession) Events() <-chan interceptor.CallRecord { return f.events }
func (f *fakeSession) Lost() uint64                         { return f.lost }
func (f *fakeSession) Stop(_ context.Context) error {
	f.stopped = true
	return f.stopErr
}

type fakeBackend struct {
	caps         capture.Capabilities
	preflightErr error
	startErr     error
	sess         *fakeSession
	gotSpec      capture.LaunchSpec
}

func (b *fakeBackend) Preflight(_ context.Context) (capture.Capabilities, error) {
	return b.caps, b.preflightErr
}

func (b *fakeBackend) Start(_ context.Context, spec capture.LaunchSpec) (capture.Session, error) {
	b.gotSpec = spec
	if b.startErr != nil {
		return nil, b.startErr
	}
	return b.sess, nil
}

type sliceRecorder struct {
	records []interceptor.CallRecord
}

func (s *sliceRecorder) Record(rec interceptor.CallRecord) {
	s.records = append(s.records, rec)
}

func TestManagerRun_NormalizesAndForwardsEvents(t *testing.T) {
	evCh := make(chan interceptor.CallRecord, 2)
	evCh <- interceptor.CallRecord{Type: "SYS_OPENAT", Path: "/tmp/a"}
	evCh <- interceptor.CallRecord{Type: "SYS_CONNECT", Addr: "127.0.0.1", Port: 8080}
	close(evCh)

	sess := &fakeSession{events: evCh, lost: 3}
	backend := &fakeBackend{
		caps: capture.Capabilities{"fs": capture.SignalFull, "net": capture.SignalPartial},
		sess: sess,
	}
	rec := &sliceRecorder{}

	mgr := &Manager{Backend: backend, Recorder: rec}
	spec := capture.LaunchSpec{
		Command: "/bin/true",
		Profile: "strict",
		Decoys:  []string{"/tmp/decoy"},
	}

	sum, err := mgr.Run(context.Background(), spec)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if !sess.stopped {
		t.Fatal("expected session Stop() to be called")
	}
	if sum.Lost != 3 {
		t.Fatalf("Summary.Lost = %d, want 3", sum.Lost)
	}
	if len(sum.Events) != 2 || len(rec.records) != 2 {
		t.Fatalf("got %d summary events and %d recorded, want 2", len(sum.Events), len(rec.records))
	}
	if sum.Events[0].SchemaVersion != interceptor.CallRecordSchemaVersion || sum.Events[0].Type != "openat" {
		t.Fatalf("unexpected normalized event[0]: %+v", sum.Events[0])
	}
	if sum.Events[1].Category != interceptor.CategoryNetwork {
		t.Fatalf("unexpected normalized event[1] category: %q", sum.Events[1].Category)
	}
	if backend.gotSpec.Profile != "strict" || len(backend.gotSpec.Decoys) != 1 {
		t.Fatalf("LaunchSpec not forwarded intact: %+v", backend.gotSpec)
	}
}

func TestManagerRun_ContextCancellationStopsSession(t *testing.T) {
	evCh := make(chan interceptor.CallRecord)
	sess := &fakeSession{events: evCh, lost: 1}
	backend := &fakeBackend{
		caps: capture.Capabilities{"fs": capture.SignalPartial},
		sess: sess,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	mgr := &Manager{Backend: backend}
	sum, err := mgr.Run(ctx, capture.LaunchSpec{Command: "/bin/sleep"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run() error = %v, want context.DeadlineExceeded", err)
	}
	if !sess.stopped {
		t.Fatal("expected session Stop() to be called on cancellation")
	}
	if sum.Lost != 1 {
		t.Fatalf("Summary.Lost = %d, want 1", sum.Lost)
	}
}

func TestManagerRun_Errors(t *testing.T) {
	var nilMgr *Manager
	if _, err := nilMgr.Run(context.Background(), capture.LaunchSpec{}); err == nil {
		t.Fatal("expected error for nil Manager")
	}

	preflightErr := errors.New("no permissions")
	mgr := &Manager{Backend: &fakeBackend{preflightErr: preflightErr}}
	if _, err := mgr.Run(context.Background(), capture.LaunchSpec{}); !errors.Is(err, preflightErr) {
		t.Fatalf("Run() error = %v, want %v", err, preflightErr)
	}
}
