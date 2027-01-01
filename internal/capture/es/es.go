// Package es implements a macOS Endpoint Security capture.Backend
// and cross-platform ES event/process-tree decoding logic.
package es

import (
	"strings"
	"sync"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

// Endpoint Security event type names emitted by macOS/GBRLWatchES.
const (
	EventNotifyExec   = "NOTIFY_EXEC"
	EventNotifyFork   = "NOTIFY_FORK"
	EventNotifyExit   = "NOTIFY_EXIT"
	EventNotifyOpen   = "NOTIFY_OPEN"
	EventNotifyCreate = "NOTIFY_CREATE"
	EventNotifyRename = "NOTIFY_RENAME"
	EventNotifyUnlink = "NOTIFY_UNLINK"
	EventAuthOpen     = "AUTH_OPEN"
	EventAuthExec     = "AUTH_EXEC"
)

// RawEvent is the JSON payload streamed from the Swift Endpoint Security
// System Extension over the authenticated local IPC socket.
type RawEvent struct {
	EventType        string    `json:"event_type"`
	AuthID           uint64    `json:"auth_id,omitempty"`
	PID              int32     `json:"pid"`
	PIDVersion       uint32    `json:"pid_version"`
	PPID             int32     `json:"ppid"`
	ParentPIDVersion uint32    `json:"parent_pid_version"`
	UID              uint32    `json:"uid"`
	Timestamp        time.Time `json:"timestamp"`
	Exe              string    `json:"exe,omitempty"`
	Args             []string  `json:"args,omitempty"`
	Path             string    `json:"path,omitempty"`
	DestPath         string    `json:"dest_path,omitempty"`
	Flags            uint64    `json:"flags,omitempty"`
	Mode             uint32    `json:"mode,omitempty"`
}

// AuthResponse is sent back over the local IPC socket for AUTH_OPEN / AUTH_EXEC.
type AuthResponse struct {
	AuthID uint64 `json:"auth_id"`
	Allow  bool   `json:"allow"`
}

// ProcessKey uniquely identifies a macOS process instance using audit_token_t
// PID + pidversion to defeat PID reuse.
type ProcessKey struct {
	PID        int32
	PIDVersion uint32
}

// ProcessTracker tracks the monitored process tree on macOS using
// audit_token_t (pid, pidversion) pairs.
type ProcessTracker struct {
	mu      sync.RWMutex
	active  map[ProcessKey]struct{}
	parents map[ProcessKey]ProcessKey
	byPID   map[int32]uint32 // latest tracked pidversion per PID
}

// NewProcessTracker creates a ProcessTracker seeded with root (pid, pidVersion).
func NewProcessTracker(rootPID int32, rootPIDVersion uint32) *ProcessTracker {
	pt := &ProcessTracker{
		active:  make(map[ProcessKey]struct{}),
		parents: make(map[ProcessKey]ProcessKey),
		byPID:   make(map[int32]uint32),
	}
	if rootPID > 0 {
		k := ProcessKey{PID: rootPID, PIDVersion: rootPIDVersion}
		pt.active[k] = struct{}{}
		pt.byPID[rootPID] = rootPIDVersion
	}
	return pt
}

// OnFork registers a child process if its parent (ppid, parentVer) is tracked.
func (pt *ProcessTracker) OnFork(pid int32, pidVer uint32, ppid int32, parentVer uint32) bool {
	if pid <= 0 {
		return false
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()

	pk := ProcessKey{PID: pid, PIDVersion: pidVer}
	if _, ok := pt.active[pk]; ok {
		return true
	}

	parentKey := ProcessKey{PID: ppid, PIDVersion: parentVer}
	if _, ok := pt.active[parentKey]; !ok {
		// Fallback when parentVer is 0 (e.g., synthetic/root edge): check byPID.
		if parentVer != 0 {
			return false
		}
		if curVer, hasPID := pt.byPID[ppid]; !hasPID {
			return false
		} else {
			parentKey.PIDVersion = curVer
		}
	}

	pt.active[pk] = struct{}{}
	pt.parents[pk] = parentKey
	pt.byPID[pid] = pidVer
	return true
}

// OnExec updates tracking for an exec'd process (which may retain or change
// pidversion depending on setuid/exec semantics).
func (pt *ProcessTracker) OnExec(pid int32, pidVer uint32, ppid int32, parentVer uint32) bool {
	if pid <= 0 {
		return false
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()

	pk := ProcessKey{PID: pid, PIDVersion: pidVer}
	if _, ok := pt.active[pk]; ok {
		return true
	}
	// Same PID with earlier pidversion (execve replacing image).
	if prevVer, hasPID := pt.byPID[pid]; hasPID {
		prevKey := ProcessKey{PID: pid, PIDVersion: prevVer}
		if parent, hasParent := pt.parents[prevKey]; hasParent {
			pt.parents[pk] = parent
		}
		delete(pt.active, prevKey)
		delete(pt.parents, prevKey)
		pt.active[pk] = struct{}{}
		pt.byPID[pid] = pidVer
		return true
	}
	// Check parent.
	parentKey := ProcessKey{PID: ppid, PIDVersion: parentVer}
	if _, ok := pt.active[parentKey]; !ok {
		if parentVer != 0 {
			return false
		}
		curVer, hasPID := pt.byPID[ppid]
		if !hasPID {
			return false
		}
		parentKey.PIDVersion = curVer
	}
	pt.active[pk] = struct{}{}
	pt.parents[pk] = parentKey
	pt.byPID[pid] = pidVer
	return true
}

// OnExit removes (pid, pidVer) from the active tree. A mismatched pidVer
// (stale exit for a reused PID) is ignored.
func (pt *ProcessTracker) OnExit(pid int32, pidVer uint32) bool {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	pk := ProcessKey{PID: pid, PIDVersion: pidVer}
	if _, ok := pt.active[pk]; !ok {
		return false
	}
	delete(pt.active, pk)
	delete(pt.parents, pk)
	if curVer, ok := pt.byPID[pid]; ok && curVer == pidVer {
		delete(pt.byPID, pid)
	}
	return true
}

// IsTracked reports whether (pid, pidVer) is currently active in the tree.
func (pt *ProcessTracker) IsTracked(pid int32, pidVer uint32) bool {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	_, ok := pt.active[ProcessKey{PID: pid, PIDVersion: pidVer}]
	return ok
}

// Count returns the number of active processes in the monitored tree.
func (pt *ProcessTracker) Count() int {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	return len(pt.active)
}

// DecodeRawEvent filters ev against tracker and translates it into a normalized
// CallRecord with EngineEndpointSecurity.
func DecodeRawEvent(ev RawEvent, tracker *ProcessTracker) (interceptor.CallRecord, bool) {
	if tracker == nil {
		return interceptor.CallRecord{}, false
	}

	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	evType := strings.ToUpper(strings.TrimSpace(ev.EventType))

	switch evType {
	case EventNotifyFork:
		if !tracker.OnFork(ev.PID, ev.PIDVersion, ev.PPID, ev.ParentPIDVersion) {
			return interceptor.CallRecord{}, false
		}
		return interceptor.CallRecord{
			Timestamp: ts,
			Engine:    interceptor.EngineEndpointSecurity,
			Category:  interceptor.CategoryProcess,
			PID:       ev.PID,
			PPID:      ev.PPID,
			Exe:       ev.Exe,
			Type:      "fork",
		}, true

	case EventNotifyExec, EventAuthExec:
		if !tracker.OnExec(ev.PID, ev.PIDVersion, ev.PPID, ev.ParentPIDVersion) {
			return interceptor.CallRecord{}, false
		}
		path := ev.Path
		if path == "" {
			path = ev.Exe
		}
		return interceptor.CallRecord{
			Timestamp: ts,
			Engine:    interceptor.EngineEndpointSecurity,
			Category:  interceptor.CategoryProcess,
			PID:       ev.PID,
			PPID:      ev.PPID,
			Exe:       ev.Exe,
			Path:      path,
			Args:      ev.Args,
			Type:      "execve",
		}, true

	case EventNotifyExit:
		if !tracker.OnExit(ev.PID, ev.PIDVersion) {
			return interceptor.CallRecord{}, false
		}
		return interceptor.CallRecord{
			Timestamp: ts,
			Engine:    interceptor.EngineEndpointSecurity,
			Category:  interceptor.CategoryProcess,
			PID:       ev.PID,
			PPID:      ev.PPID,
			Exe:       ev.Exe,
			Type:      "exit",
		}, true
	}

	// File events require the emitting process to be in the tracked tree.
	if !tracker.IsTracked(ev.PID, ev.PIDVersion) {
		return interceptor.CallRecord{}, false
	}

	switch evType {
	case EventNotifyOpen, EventAuthOpen:
		return interceptor.CallRecord{
			Timestamp: ts,
			Engine:    interceptor.EngineEndpointSecurity,
			Category:  interceptor.CategoryFilesystem,
			PID:       ev.PID,
			PPID:      ev.PPID,
			Exe:       ev.Exe,
			Path:      ev.Path,
			Flags:     ev.Flags,
			Type:      "openat",
		}, true
	case EventNotifyCreate:
		return interceptor.CallRecord{
			Timestamp: ts,
			Engine:    interceptor.EngineEndpointSecurity,
			Category:  interceptor.CategoryFilesystem,
			PID:       ev.PID,
			PPID:      ev.PPID,
			Exe:       ev.Exe,
			Path:      ev.Path,
			Flags:     ev.Flags,
			Type:      "openat",
		}, true
	case EventNotifyRename:
		path := ev.DestPath
		if path == "" {
			path = ev.Path
		}
		return interceptor.CallRecord{
			Timestamp: ts,
			Engine:    interceptor.EngineEndpointSecurity,
			Category:  interceptor.CategoryFilesystem,
			PID:       ev.PID,
			PPID:      ev.PPID,
			Exe:       ev.Exe,
			Path:      path,
			Type:      "renameat2",
		}, true
	case EventNotifyUnlink:
		return interceptor.CallRecord{
			Timestamp: ts,
			Engine:    interceptor.EngineEndpointSecurity,
			Category:  interceptor.CategoryFilesystem,
			PID:       ev.PID,
			PPID:      ev.PPID,
			Exe:       ev.Exe,
			Path:      ev.Path,
			Type:      "unlinkat",
		}, true
	default:
		return interceptor.CallRecord{}, false
	}
}
