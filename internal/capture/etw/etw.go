// Package etw implements a Windows Event Tracing (ETW) capture.Backend
// and cross-platform ETW event/process-tree decoding logic.
package etw

import (
	"strings"
	"sync"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

// Standard Windows ETW provider GUIDs.
const (
	ProviderKernelProcess  = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"
	ProviderKernelFile     = "{EDD08927-9CC4-4E65-B970-C2560FB5C289}"
	ProviderKernelRegistry = "{70EB4F03-C1DE-4F73-A051-33D13D5413BD}"
	ProviderKernelNetwork  = "{7DD42A49-5329-4832-8DFD-43D979153A88}"
)

// ETW Event IDs for the kernel providers.
const (
	EventProcessStart uint16 = 1
	EventProcessStop  uint16 = 2

	EventFileCreate uint16 = 12
	EventFileWrite  uint16 = 15
	EventFileDelete uint16 = 26
	EventFileRename uint16 = 27

	EventRegOpenKey    uint16 = 1
	EventRegSetValue   uint16 = 5
	EventRegQueryValue uint16 = 7

	EventNetTcpConnect uint16 = 12
	EventNetTcpSend    uint16 = 10
	EventNetUdpSend    uint16 = 42
)

// RawEvent is an OS-agnostic representation of a parsed ETW EVENT_RECORD.
type RawEvent struct {
	ProviderGUID    string
	EventID         uint16
	PID             uint32
	TID             uint32
	PPID            uint32
	ProcessStartKey uint64
	Timestamp       time.Time
	Path            string
	Addr            string
	Port            uint16
	DataSize        int
	Flags           uint64
}

// ProcessTracker tracks the full child process tree from a root Windows PID,
// keyed by (PID, ProcessStartKey) to defeat PID reuse.
type ProcessTracker struct {
	mu      sync.RWMutex
	active  map[uint32]uint64 // pid -> processStartKey
	parents map[uint32]uint32 // pid -> ppid
}

// NewProcessTracker creates a ProcessTracker seeded with rootPID.
func NewProcessTracker(rootPID uint32, rootStartKey uint64) *ProcessTracker {
	pt := &ProcessTracker{
		active:  make(map[uint32]uint64),
		parents: make(map[uint32]uint32),
	}
	if rootPID > 0 {
		pt.active[rootPID] = rootStartKey
	}
	return pt
}

// OnProcessStart registers pid if ppid is already tracked (or pid is already
// active) and returns true if pid belongs to the monitored tree.
func (pt *ProcessTracker) OnProcessStart(pid, ppid uint32, startKey uint64) bool {
	if pid == 0 {
		return false
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()

	if _, isRoot := pt.active[pid]; isRoot {
		if startKey != 0 {
			pt.active[pid] = startKey
		}
		return true
	}
	if _, parentTracked := pt.active[ppid]; !parentTracked {
		return false
	}
	pt.active[pid] = startKey
	pt.parents[pid] = ppid
	return true
}

// OnProcessStop removes pid from the active tree if startKey matches (or is 0).
func (pt *ProcessTracker) OnProcessStop(pid uint32, startKey uint64) bool {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	curKey, ok := pt.active[pid]
	if !ok {
		return false
	}
	if startKey != 0 && curKey != 0 && curKey != startKey {
		// PID was reused before old stop event arrived; ignore stale stop.
		return false
	}
	delete(pt.active, pid)
	delete(pt.parents, pid)
	return true
}

// IsTracked reports whether pid is currently in the monitored process tree.
func (pt *ProcessTracker) IsTracked(pid uint32) bool {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	_, ok := pt.active[pid]
	return ok
}

// ParentPID returns the tracked parent PID for pid, or 0 if unknown.
func (pt *ProcessTracker) ParentPID(pid uint32) uint32 {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	return pt.parents[pid]
}

// Count returns the number of currently active processes in the tree.
func (pt *ProcessTracker) Count() int {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	return len(pt.active)
}

// DecodeRawEvent filters ev against tracker and translates it into a normalized
// CallRecord with EngineETW.
func DecodeRawEvent(ev RawEvent, tracker *ProcessTracker) (interceptor.CallRecord, bool) {
	if tracker == nil {
		return interceptor.CallRecord{}, false
	}

	prov := strings.ToUpper(ev.ProviderGUID)
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	if prov == ProviderKernelProcess {
		switch ev.EventID {
		case EventProcessStart:
			if !tracker.OnProcessStart(ev.PID, ev.PPID, ev.ProcessStartKey) {
				return interceptor.CallRecord{}, false
			}
			return interceptor.CallRecord{
				Timestamp: ts,
				Engine:    interceptor.EngineETW,
				Category:  interceptor.CategoryProcess,
				PID:       int32(ev.PID),
				PPID:      int32(ev.PPID),
				TID:       int32(ev.TID),
				Type:      "execve",
				Path:      ev.Path,
			}.Normalize(), true
		case EventProcessStop:
			ppid := tracker.ParentPID(ev.PID)
			if !tracker.OnProcessStop(ev.PID, ev.ProcessStartKey) {
				return interceptor.CallRecord{}, false
			}
			return interceptor.CallRecord{
				Timestamp: ts,
				Engine:    interceptor.EngineETW,
				Category:  interceptor.CategoryProcess,
				PID:       int32(ev.PID),
				PPID:      int32(ppid),
				TID:       int32(ev.TID),
				Type:      "proc_exit",
				Path:      ev.Path,
			}.Normalize(), true
		default:
			return interceptor.CallRecord{}, false
		}
	}

	if !tracker.IsTracked(ev.PID) {
		return interceptor.CallRecord{}, false
	}

	ppid := tracker.ParentPID(ev.PID)
	rec := interceptor.CallRecord{
		Timestamp: ts,
		Engine:    interceptor.EngineETW,
		PID:       int32(ev.PID),
		PPID:      int32(ppid),
		TID:       int32(ev.TID),
		Path:      ev.Path,
		Addr:      ev.Addr,
		Port:      ev.Port,
		DataSize:  ev.DataSize,
		Flags:     ev.Flags,
	}

	switch prov {
	case ProviderKernelFile:
		rec.Category = interceptor.CategoryFilesystem
		switch ev.EventID {
		case EventFileCreate:
			rec.Type = "openat"
		case EventFileWrite:
			rec.Type = "write"
		case EventFileDelete:
			rec.Type = "unlinkat"
		case EventFileRename:
			rec.Type = "renameat2"
		default:
			return interceptor.CallRecord{}, false
		}
	case ProviderKernelRegistry:
		rec.Category = interceptor.CategoryFilesystem
		switch ev.EventID {
		case EventRegOpenKey, EventRegQueryValue:
			rec.Type = "openat"
		case EventRegSetValue:
			rec.Type = "write"
			rec.Flags = 1 // O_WRONLY equivalent for persistence detection
		default:
			return interceptor.CallRecord{}, false
		}
	case ProviderKernelNetwork:
		rec.Category = interceptor.CategoryNetwork
		switch ev.EventID {
		case EventNetTcpConnect:
			rec.Type = "connect"
		case EventNetTcpSend, EventNetUdpSend:
			rec.Type = "sendto"
		default:
			return interceptor.CallRecord{}, false
		}
	default:
		return interceptor.CallRecord{}, false
	}

	return rec.Normalize(), true
}
