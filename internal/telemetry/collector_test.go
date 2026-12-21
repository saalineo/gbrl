package telemetry_test

import (
	"sync"
	"testing"
	"time"

	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/telemetry"
)

func TestRecordingCollector_ConcurrentAndNonBlocking(t *testing.T) {
	c := telemetry.NewRecordingCollector(0)

	const workers = 8
	const perWorker = 500
	var wg sync.WaitGroup
	wg.Add(workers)

	for w := 0; w < workers; w++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				cat := interceptor.CategoryFilesystem
				if i%2 == 0 {
					cat = interceptor.CategoryNetwork
				}
				c.Record(interceptor.CallRecord{
					Timestamp: time.Now(),
					Engine:    interceptor.EnginePtrace,
					PID:       int32(id),
					Category:  cat,
					Type:      "write",
					DataSize:  i,
					DryRun:    true,
				})
			}
		}(w)
	}
	wg.Wait()

	if got := c.Len(); got != workers*perWorker {
		t.Fatalf("Len() = %d, want %d", got, workers*perWorker)
	}
	if c.Dropped() != 0 {
		t.Fatalf("Dropped() = %d, want 0", c.Dropped())
	}

	fsEvents := c.ByCategory(interceptor.CategoryFilesystem)
	netEvents := c.ByCategory(interceptor.CategoryNetwork)
	if len(fsEvents)+len(netEvents) != workers*perWorker {
		t.Fatalf("category counts %d + %d != %d", len(fsEvents), len(netEvents), workers*perWorker)
	}

	c.Reset()
	if c.Len() != 0 {
		t.Fatalf("Len() after Reset = %d, want 0", c.Len())
	}
}

func TestRecordingCollector_BoundedDropsNonBlocking(t *testing.T) {
	c := telemetry.NewRecordingCollector(3)

	for i := 0; i < 5; i++ {
		c.Record(interceptor.CallRecord{
			Category: interceptor.CategoryTiming,
			Type:     "clock_time_get",
			ClockID:  uint32(i),
		})
	}

	if got := c.Len(); got != 3 {
		t.Fatalf("Len() = %d, want 3", got)
	}
	if got := c.Dropped(); got != 2 {
		t.Fatalf("Dropped() = %d, want 2", got)
	}

	events := c.Events()
	if len(events) != 3 {
		t.Fatalf("Events() len = %d, want 3", len(events))
	}
}
