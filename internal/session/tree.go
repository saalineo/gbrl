package session

import (
	"sync"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

// Attribution classifies what role a process plays within a watched session.
type Attribution string

const (
	AttributionAgent       Attribution = "agent"
	AttributionTool        Attribution = "tool"
	AttributionProjectCode Attribution = "project_code"
)

// ProcessKey uniquely identifies a process instance across PID reuse.
type ProcessKey struct {
	PID         int32
	StartTimeNS int64
}

func makeProcessKey(pid int32, startTime time.Time) ProcessKey {
	var ns int64
	if !startTime.IsZero() {
		ns = startTime.UTC().UnixNano()
	}
	return ProcessKey{PID: pid, StartTimeNS: ns}
}

// ProcessNode represents a single process instance in the live process tree.
type ProcessNode struct {
	PID         int32
	PPID        int32
	StartTime   time.Time
	Exe         string
	Argv        []string
	Attribution Attribution
}

// ProcessTree tracks live and historical processes keyed by (PID, StartTime)
// and propagates Attribution across fork/exec boundaries.
type ProcessTree struct {
	mu          sync.RWMutex
	nodes       map[ProcessKey]ProcessNode
	latestByPID map[int32]ProcessKey
}

// NewProcessTree creates an empty ProcessTree.
func NewProcessTree() *ProcessTree {
	return &ProcessTree{
		nodes:       make(map[ProcessKey]ProcessNode),
		latestByPID: make(map[int32]ProcessKey),
	}
}

// RegisterRoot inserts or updates the root process with the given attribution
// (defaulting to AttributionAgent when empty).
func (t *ProcessTree) RegisterRoot(pid int32, startTime time.Time, exe string, argv []string, attr Attribution) ProcessNode {
	if attr == "" {
		attr = AttributionAgent
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	key := makeProcessKey(pid, startTime)
	node := ProcessNode{
		PID:         pid,
		PPID:        0,
		StartTime:   startTime,
		Exe:         exe,
		Argv:        interceptor.RedactArgs(argv),
		Attribution: attr,
	}
	t.nodes[key] = node
	t.latestByPID[pid] = key
	return node
}

// Fork registers a child process, inheriting Attribution from its parent
// (matched by parentPID+parentStart, or latest parentPID when parentStart is zero).
func (t *ProcessTree) Fork(
	parentPID int32,
	parentStart time.Time,
	childPID int32,
	childStart time.Time,
	exe string,
	argv []string,
) ProcessNode {
	t.mu.Lock()
	defer t.mu.Unlock()

	attr := t.resolveParentAttributionLocked(parentPID, parentStart)
	key := makeProcessKey(childPID, childStart)
	node := ProcessNode{
		PID:         childPID,
		PPID:        parentPID,
		StartTime:   childStart,
		Exe:         exe,
		Argv:        interceptor.RedactArgs(argv),
		Attribution: attr,
	}
	t.nodes[key] = node
	t.latestByPID[childPID] = key
	return node
}

// Observe records or updates a process from a CallRecord, propagating parent
// attribution on newly observed child processes and handling PID reuse via
// (PID, StartTime).
func (t *ProcessTree) Observe(rec interceptor.CallRecord) ProcessNode {
	startTime := rec.StartTime
	if startTime.IsZero() {
		startTime = rec.Timestamp
	}

	argv := rec.RedactedArgv
	if len(argv) == 0 && len(rec.Args) > 0 {
		argv = interceptor.RedactArgs(rec.Args)
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	key := makeProcessKey(rec.PID, startTime)
	if existing, ok := t.nodes[key]; ok {
		if rec.Exe != "" {
			existing.Exe = rec.Exe
		}
		if len(argv) > 0 {
			existing.Argv = argv
		}
		if rec.PPID != 0 && existing.PPID == 0 {
			existing.PPID = rec.PPID
		}
		t.nodes[key] = existing
		t.latestByPID[rec.PID] = key
		return existing
	}

	attr := t.resolveParentAttributionLocked(rec.PPID, time.Time{})
	node := ProcessNode{
		PID:         rec.PID,
		PPID:        rec.PPID,
		StartTime:   startTime,
		Exe:         rec.Exe,
		Argv:        argv,
		Attribution: attr,
	}
	t.nodes[key] = node
	t.latestByPID[rec.PID] = key
	return node
}

// SetAttribution updates the Attribution of an existing (PID, StartTime) node.
func (t *ProcessTree) SetAttribution(pid int32, startTime time.Time, attr Attribution) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	key := makeProcessKey(pid, startTime)
	node, ok := t.nodes[key]
	if !ok {
		return false
	}
	node.Attribution = attr
	t.nodes[key] = node
	return true
}

// Get returns the ProcessNode for the exact (PID, StartTime) pair.
func (t *ProcessTree) Get(pid int32, startTime time.Time) (ProcessNode, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	node, ok := t.nodes[makeProcessKey(pid, startTime)]
	return node, ok
}

// LookupPID returns the most recently observed ProcessNode for pid.
func (t *ProcessTree) LookupPID(pid int32) (ProcessNode, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	key, ok := t.latestByPID[pid]
	if !ok {
		return ProcessNode{}, false
	}
	node, ok := t.nodes[key]
	return node, ok
}

// Len returns the total number of distinct (PID, StartTime) nodes tracked.
func (t *ProcessTree) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.nodes)
}

func (t *ProcessTree) resolveParentAttributionLocked(parentPID int32, parentStart time.Time) Attribution {
	if parentPID > 0 {
		if !parentStart.IsZero() {
			if p, ok := t.nodes[makeProcessKey(parentPID, parentStart)]; ok && p.Attribution != "" {
				return p.Attribution
			}
		}
		if pKey, ok := t.latestByPID[parentPID]; ok {
			if p, ok := t.nodes[pKey]; ok && p.Attribution != "" {
				return p.Attribution
			}
		}
	}
	return AttributionAgent
}
