// Package telemetry provides event logging and export facilities, including
// a lock-free ring buffer for high-frequency telemetry and a CSV writer for
// post-hoc analysis of collected events.
package telemetry

import (
	"encoding/csv"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

var csvHeader = []string{
	"timestamp", "pid", "syscall_nr", "syscall_name",
	"arg0", "arg1", "arg2", "arg3", "arg4", "arg5",
	"return_val", "action", "resolved_path",
}

// LogEvent represents a single recorded syscall interception.
type LogEvent struct {
	Timestamp    time.Time
	PID          int
	SyscallNr    uint64
	SyscallName  string
	Args         [6]uint64
	ReturnVal    uint64
	Action       string // Allow | Kill | Freeze | Deny
	ResolvedPath string
}

// CSVWriter consumes LogEvents from a RingBuffer and persists them to a CSV file.
type CSVWriter struct {
	rb   *RingBuffer[LogEvent]
	w    *csv.Writer
	f    *os.File
	done chan struct{}
	wg   sync.WaitGroup
}

// NewCSVWriter initializes a CSVWriter that appends events to the specified file.
func NewCSVWriter(path string, rb *RingBuffer[LogEvent]) (*CSVWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open log file %q: %w", path, err)
	}
	w := csv.NewWriter(f)
	cw := &CSVWriter{rb: rb, w: w, f: f, done: make(chan struct{})}

	// Write header only if the file is brand new (zero size).
	info, _ := f.Stat()
	if info.Size() == 0 {
		_ = w.Write(csvHeader)
		w.Flush()
	}
	return cw, nil
}

// Start begins draining the ring buffer in a background goroutine.
func (cw *CSVWriter) Start() {
	cw.wg.Add(1)
	go func() {
		defer cw.wg.Done()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-cw.done:
				cw.drain()
				cw.w.Flush()
				cw.f.Close()
				return
			case <-ticker.C:
				cw.drain()
				cw.w.Flush()
			}
		}
	}()
}

// Stop flushes all pending events and closes the log file.
func (cw *CSVWriter) Stop() {
	close(cw.done)
	cw.wg.Wait()
}

func (cw *CSVWriter) drain() {
	for {
		ev, err := cw.rb.Pop()
		if err != nil {
			return
		}
		_ = cw.w.Write(formatLogEventRow(ev))
	}
}

func formatLogEventRow(ev LogEvent) []string {
	return []string{
		ev.Timestamp.UTC().Format(time.RFC3339Nano),
		fmt.Sprintf("%d", ev.PID),
		fmt.Sprintf("%d", ev.SyscallNr),
		ev.SyscallName,
		fmt.Sprintf("%d", ev.Args[0]),
		fmt.Sprintf("%d", ev.Args[1]),
		fmt.Sprintf("%d", ev.Args[2]),
		fmt.Sprintf("%d", ev.Args[3]),
		fmt.Sprintf("%d", ev.Args[4]),
		fmt.Sprintf("%d", ev.Args[5]),
		fmt.Sprintf("%d", ev.ReturnVal),
		ev.Action,
		ev.ResolvedPath,
	}
}

// CallRecordToLogEvent converts a normalized CallRecord into a LogEvent for CSV export.
func CallRecordToLogEvent(rec interceptor.CallRecord) LogEvent {
	target := rec.Path
	if target == "" && rec.Addr != "" {
		if rec.Port > 0 {
			target = fmt.Sprintf("%s:%d", rec.Addr, rec.Port)
		} else {
			target = rec.Addr
		}
	}
	name := rec.Type
	if name == "" {
		name = string(rec.Category)
	}
	return LogEvent{
		Timestamp:    rec.Timestamp,
		PID:          int(rec.PID),
		SyscallNr:    rec.SyscallNr,
		SyscallName:  name,
		ReturnVal:    uint64(rec.DataSize),
		Action:       rec.Decision.String(),
		ResolvedPath: target,
	}
}

// WriteCallRecordsCSV writes a slice of CallRecord events to path in the
// standard GBRL CSV syscall trace format.
func WriteCallRecordsCSV(path string, records []interceptor.CallRecord) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create csv trace %q: %w", path, err)
	}

	w := csv.NewWriter(f)
	if err := w.Write(csvHeader); err != nil {
		_ = f.Close()
		return fmt.Errorf("write csv header %q: %w", path, err)
	}
	for _, rec := range records {
		if err := w.Write(formatLogEventRow(CallRecordToLogEvent(rec))); err != nil {
			_ = f.Close()
			return fmt.Errorf("write csv row %q: %w", path, err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		_ = f.Close()
		return fmt.Errorf("flush csv trace %q: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close csv trace %q: %w", path, err)
	}
	return nil
}
