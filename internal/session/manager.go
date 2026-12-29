package session

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
)

const defaultStopTimeout = 2 * time.Second

// Summary captures the outcome of a monitored capture session.
type Summary struct {
	Capabilities capture.Capabilities     `json:"capabilities"`
	Events       []interceptor.CallRecord `json:"events"`
	Lost         uint64                   `json:"lost"`
	Duration     time.Duration            `json:"duration"`
}

// Manager orchestrates a capture.Backend session, normalizing CallRecords and
// optionally forwarding them to an interceptor.Recorder.
type Manager struct {
	Backend  capture.Backend
	Recorder interceptor.Recorder
}

// Run performs backend preflight, starts a capture session for spec, drains
// normalized CallRecord events until the session ends or ctx is cancelled,
// and stops the session cleanly.
func (m *Manager) Run(ctx context.Context, spec capture.LaunchSpec) (Summary, error) {
	if m == nil || m.Backend == nil {
		return Summary{}, errors.New("session: backend is required")
	}

	start := time.Now()
	caps, err := m.Backend.Preflight(ctx)
	if err != nil {
		return Summary{}, fmt.Errorf("session: preflight: %w", err)
	}

	sess, err := m.Backend.Start(ctx, spec)
	if err != nil {
		return Summary{Capabilities: caps}, fmt.Errorf("session: start: %w", err)
	}

	var events []interceptor.CallRecord
	evCh := sess.Events()

drain:
	for evCh != nil {
		select {
		case rec, ok := <-evCh:
			if !ok {
				break drain
			}
			norm := rec.Normalize()
			events = append(events, norm)
			if m.Recorder != nil {
				m.Recorder.Record(norm)
			}
		case <-ctx.Done():
			break drain
		}
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), defaultStopTimeout)
	defer cancel()

	stopErr := sess.Stop(stopCtx)
	summary := Summary{
		Capabilities: caps,
		Events:       events,
		Lost:         sess.Lost(),
		Duration:     time.Since(start),
	}
	if stopErr != nil {
		return summary, fmt.Errorf("session: stop: %w", stopErr)
	}
	if ctx.Err() != nil {
		return summary, ctx.Err()
	}
	return summary, nil
}
