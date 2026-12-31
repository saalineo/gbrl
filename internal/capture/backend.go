package capture

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/local/gbrl/internal/interceptor"
)

// SignalLevel describes how completely a capture backend observes a telemetry domain.
type SignalLevel string

const (
	SignalFull    SignalLevel = "full"
	SignalPartial SignalLevel = "partial"
	SignalBlind   SignalLevel = "blind"
)

// String returns the canonical string representation of the SignalLevel.
func (s SignalLevel) String() string {
	if s == "" {
		return string(SignalBlind)
	}
	return string(s)
}

// Capabilities maps behavioral telemetry domains (e.g. "fs", "net", "proc") to
// the SignalLevel supported by a Backend on the current host.
type Capabilities map[string]SignalLevel

// Level returns the SignalLevel for domain, defaulting to SignalBlind when absent.
func (c Capabilities) Level(domain string) SignalLevel {
	if len(c) == 0 {
		return SignalBlind
	}
	if lvl, ok := c[domain]; ok && lvl != "" {
		return lvl
	}
	return SignalBlind
}

// String formats Capabilities deterministically by sorted domain name.
func (c Capabilities) String() string {
	if len(c) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", k, c[k].String()))
	}
	return strings.Join(parts, ", ")
}

// LaunchSpec defines the OS-agnostic target process and monitoring setup.
type LaunchSpec struct {
	Command      string
	Args         []string
	WorkDir      string
	Env          []string
	Profile      string
	Decoys       []string
	BlockEvasion bool
	Stdin        io.Reader `json:"-"`
	Stdout       io.Writer `json:"-"`
	Stderr       io.Writer `json:"-"`
}

// Backend is an OS-agnostic capture provider capable of probing host
// observability and launching monitored sessions.
type Backend interface {
	Preflight(ctx context.Context) (Capabilities, error)
	Start(ctx context.Context, spec LaunchSpec) (Session, error)
}

// Session represents an active monitored execution emitting CallRecord events.
type Session interface {
	Events() <-chan interceptor.CallRecord
	Lost() uint64
	Stop(ctx context.Context) error
}
