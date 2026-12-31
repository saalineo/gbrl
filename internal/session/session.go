package session

import (
	"syscall"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
)

// Session holds the live state, process tree, and metadata for an active
// monitored execution.
type Session struct {
	ID           string
	Spec         capture.LaunchSpec
	Capabilities capture.Capabilities
	StartedAt    time.Time
	Tree         *ProcessTree
}

// New creates a Session with an initialized ProcessTree.
func New(id string, spec capture.LaunchSpec) *Session {
	return &Session{
		ID:        id,
		Spec:      spec,
		StartedAt: time.Now().UTC(),
		Tree:      NewProcessTree(),
	}
}

// Record normalizes rec, stamps SessionID if unset, and updates the session's
// ProcessTree, returning the normalized record and attributed ProcessNode.
func (s *Session) Record(rec interceptor.CallRecord) (interceptor.CallRecord, ProcessNode) {
	norm := rec.Normalize()
	if norm.SessionID == "" && s.ID != "" {
		norm.SessionID = s.ID
	}
	node := s.Tree.Observe(norm)
	return norm, node
}

// KillProcessGroup sends SIGKILL to the entire process group (-pgid) as a
// fail-closed supervisor cleanup primitive.
func KillProcessGroup(pgid int) error {
	if pgid <= 0 {
		return nil
	}
	return syscall.Kill(-pgid, syscall.SIGKILL)
}
