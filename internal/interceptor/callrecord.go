package interceptor

import (
	"strings"
	"time"
)

// EventCategory classifies behavioral telemetry into normalized security domains.
type EventCategory string

const (
	CategoryFilesystem    EventCategory = "filesystem"
	CategoryNetwork       EventCategory = "network"
	CategoryProcess       EventCategory = "process"
	CategoryEntropyCrypto EventCategory = "entropy_crypto"
	CategoryTiming        EventCategory = "timing"
	CategoryUnknown       EventCategory = "unknown"
)

// EngineType identifies which execution engine or capture backend emitted the CallRecord.
type EngineType string

const (
	EngineWASM     EngineType = "wasm"
	EnginePtrace   EngineType = "ptrace"
	EngineEBPF     EngineType = "ebpf"
	EngineFSEvents EngineType = "fsevents"
	EngineETW      EngineType = "etw"
	EngineMock     EngineType = "mock"
)

// CallRecordSchemaVersion is the current schema version for CallRecord.
const CallRecordSchemaVersion = 2

// CallRecord is the unified behavioral telemetry event emitted by execution
// engines and OS-agnostic capture backends.
//
// v2 fields are strictly additive so existing v1 producers and consumers
// (such as gbrl-gate) continue to work without modification.
type CallRecord struct {
	SchemaVersion int
	SessionID     string
	Seq           uint64
	Timestamp     time.Time
	StartTime     time.Time
	Engine        EngineType
	Source        string
	PID           int32
	PPID          int32
	TID           int32
	Comm          string
	Exe           string
	ExeHash       string
	Category      EventCategory
	ResourceClass string
	Type          string
	SyscallNr     uint64
	Path          string
	FD            int32
	Flags         uint64
	DataSize      int
	Result        int64
	Errno         int32
	DurationNS    uint64
	Addr          string
	Port          uint16
	ClockID       uint32
	Args          []string
	RedactedArgv  []string
	Entropy       float64
	HighEntropy   bool
	Decision      PolicyDecision
	DryRun        bool
	Attrs         map[string]string
}

const redactedPlaceholder = "[REDACTED]"

var sensitiveArgKeys = []string{
	"token",
	"secret",
	"password",
	"passwd",
	"api_key",
	"apikey",
	"api-key",
	"auth",
	"credential",
	"bearer",
	"private_key",
	"private-key",
}

func isSensitiveKey(k string) bool {
	lower := strings.ToLower(strings.TrimLeft(k, "-"))
	for _, needle := range sensitiveArgKeys {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// RedactArgs returns a copy of args with values for secret-like flags and
// KEY=VALUE pairs replaced by "[REDACTED]".
func RedactArgs(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	out := make([]string, len(args))
	redactNext := false
	for i, arg := range args {
		if redactNext {
			out[i] = redactedPlaceholder
			redactNext = false
			continue
		}
		if idx := strings.IndexByte(arg, '='); idx > 0 {
			key := arg[:idx]
			if isSensitiveKey(key) {
				out[i] = key + "=" + redactedPlaceholder
				continue
			}
		}
		if strings.HasPrefix(arg, "-") && isSensitiveKey(arg) {
			out[i] = arg
			redactNext = true
			continue
		}
		out[i] = arg
	}
	return out
}

// Normalize returns a copy of CallRecord with SchemaVersion, Type, Category,
// and RedactedArgv populated when unset.
func (r CallRecord) Normalize() CallRecord {
	if r.SchemaVersion == 0 {
		r.SchemaVersion = CallRecordSchemaVersion
	}
	if r.Type != "" {
		r.Type = NormalizeEventName(r.Type)
	}
	if r.Category == "" {
		r.Category = NormalizeCategory(r.Type, r.HighEntropy)
	}
	if len(r.Args) > 0 && len(r.RedactedArgv) == 0 {
		r.RedactedArgv = RedactArgs(r.Args)
	}
	return r
}

// Recorder receives normalized CallRecord events without blocking execution.
type Recorder interface {
	Record(rec CallRecord)
}

// NormalizeEventName maps engine-specific syscall or WASI hook names to a
// canonical event name shared across engines.
func NormalizeEventName(name string) string {
	switch name {
	case "SYS_OPEN", "open":
		return "open"
	case "SYS_OPENAT", "openat", "path_open":
		return "openat"
	case "SYS_WRITE", "SYS_WRITEV", "write", "writev", "fd_write":
		return "write"
	case "SYS_SOCKET", "socket":
		return "socket"
	case "SYS_CONNECT", "connect", "sock_connect":
		return "connect"
	case "SYS_SENDTO", "sendto":
		return "sendto"
	case "SYS_EXECVE", "execve", "proc_spawn":
		return "execve"
	case "SYS_CLONE", "SYS_FORK", "SYS_VFORK", "clone", "fork", "vfork":
		return "clone"
	case "SYS_GETRANDOM", "getrandom", "random_get":
		return "random_get"
	case "SYS_CLOCK_GETTIME", "clock_gettime", "clock_time_get":
		return "clock_time_get"
	default:
		return name
	}
}

// NormalizeCategory classifies a normalized (or raw) event name into an
// EventCategory. High-entropy writes are promoted to CategoryEntropyCrypto.
func NormalizeCategory(eventType string, highEntropy bool) EventCategory {
	if highEntropy {
		return CategoryEntropyCrypto
	}
	switch NormalizeEventName(eventType) {
	case "open", "openat", "write":
		return CategoryFilesystem
	case "socket", "connect", "sendto":
		return CategoryNetwork
	case "execve", "clone":
		return CategoryProcess
	case "random_get":
		return CategoryEntropyCrypto
	case "clock_time_get":
		return CategoryTiming
	default:
		return CategoryUnknown
	}
}
