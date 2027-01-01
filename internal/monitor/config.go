package monitor

import (
	"log"

	"github.com/local/gbrl/internal/policy"
	"github.com/local/gbrl/internal/telemetry"
)

// EntropyObserver is the interface for entropy-based ransomware detection.
// *heuristic.EntropyTracker satisfies this interface.
type EntropyObserver interface {
	Observe(fd uint64, buf []byte) bool
	Reset(fd uint64)
}

// Config holds all runtime parameters for the monitor.
type Config struct {
	PID       int
	Pol       *policy.Policy
	RingBuf   *telemetry.RingBuffer[telemetry.LogEvent]
	Collector telemetry.Collector
	Entropy   EntropyObserver
	Logger    *log.Logger
	DryRun    bool

	// EventCh is an optional channel. When non-nil, handleEntry sends each
	// intercepted LogEvent here (non-blocking drop on full) so a TUI or other
	// consumer receives live events without polling the ring buffer.
	EventCh chan<- telemetry.LogEvent

	// StepMode, if true, will block on StepCh before each ptrace continuation.
	StepMode *bool
	StepCh   <-chan struct{}

	// ForensicDumpPath, when non-empty, triggers a process memory dump via
	// internal/memory before the tracee exits or is terminated by policy.
	ForensicDumpPath string
}
