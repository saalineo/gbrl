package interceptor

import "time"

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

// EngineType identifies which execution engine emitted the CallRecord.
type EngineType string

const (
	EngineWASM   EngineType = "wasm"
	EnginePtrace EngineType = "ptrace"
)

// CallRecord is the unified behavioral telemetry event emitted by both the
// WASM/WASI and Linux ptrace engines.
type CallRecord struct {
	Timestamp   time.Time
	Engine      EngineType
	PID         int32
	Category    EventCategory
	Type        string
	SyscallNr   uint64
	Path        string
	FD          int32
	DataSize    int
	Addr        string
	Port        uint16
	ClockID     uint32
	Args        []string
	Entropy     float64
	HighEntropy bool
	Decision    PolicyDecision
	DryRun      bool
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
