package telemetry

import (
	"sync"
	"sync/atomic"

	"github.com/local/gbrl/internal/interceptor"
)

// Collector is a non-blocking sink for normalized CallRecord events.
type Collector interface {
	Record(rec interceptor.CallRecord)
}

// RecordingCollector is a thread-safe, in-memory Collector that captures
// normalized CallRecord events during a dry-run without blocking execution.
type RecordingCollector struct {
	mu      sync.RWMutex
	events  []interceptor.CallRecord
	maxSize int
	dropped atomic.Uint64
}

// NewRecordingCollector creates a RecordingCollector. If maxSize > 0, it caps
// stored events at maxSize (dropping excess events non-blockingly and counting
// them in Dropped). If maxSize <= 0, it grows dynamically.
func NewRecordingCollector(maxSize int) *RecordingCollector {
	initialCap := 256
	if maxSize > 0 && maxSize < initialCap {
		initialCap = maxSize
	}
	return &RecordingCollector{
		events:  make([]interceptor.CallRecord, 0, initialCap),
		maxSize: maxSize,
	}
}

// Record appends a normalized CallRecord without blocking on external I/O or
// slow consumers.
func (c *RecordingCollector) Record(rec interceptor.CallRecord) {
	if len(rec.Args) > 0 {
		argsCopy := make([]string, len(rec.Args))
		copy(argsCopy, rec.Args)
		rec.Args = argsCopy
	}

	c.mu.Lock()
	if c.maxSize > 0 && len(c.events) >= c.maxSize {
		c.mu.Unlock()
		c.dropped.Add(1)
		return
	}
	c.events = append(c.events, rec)
	c.mu.Unlock()
}

// Events returns a snapshot copy of all recorded events in capture order.
func (c *RecordingCollector) Events() []interceptor.CallRecord {
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]interceptor.CallRecord, len(c.events))
	copy(out, c.events)
	return out
}

// ByCategory returns a snapshot of recorded events matching cat.
func (c *RecordingCollector) ByCategory(cat interceptor.EventCategory) []interceptor.CallRecord {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var out []interceptor.CallRecord
	for _, ev := range c.events {
		if ev.Category == cat {
			out = append(out, ev)
		}
	}
	return out
}

// Len returns the number of currently stored events.
func (c *RecordingCollector) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.events)
}

// Dropped returns the number of events dropped due to maxSize capacity.
func (c *RecordingCollector) Dropped() uint64 {
	return c.dropped.Load()
}

// Reset clears all stored events and resets the dropped counter.
func (c *RecordingCollector) Reset() {
	c.mu.Lock()
	c.events = c.events[:0]
	c.mu.Unlock()
	c.dropped.Store(0)
}
