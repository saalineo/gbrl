// Package interceptor defines the host mediation interface for WASI guest calls.
// Guest data is copied into host memory before reaching these hooks to prevent TOCTOU races.
package interceptor

type PolicyDecision int

const (
	DecisionAllow PolicyDecision = iota
	DecisionDeny
	DecisionAllowAndLog
	DecisionFreeze
	DecisionDump
	DecisionKill
)

func (d PolicyDecision) String() string {
	switch d {
	case DecisionAllow:
		return "Allow"
	case DecisionDeny:
		return "Deny"
	case DecisionAllowAndLog:
		return "AllowAndLog"
	case DecisionFreeze:
		return "Freeze"
	case DecisionDump:
		return "Dump"
	case DecisionKill:
		return "Kill"
	default:
		return "Unknown"
	}
}

// SyscallInterceptor mediates WASI calls made by the guest.
type SyscallInterceptor interface {
	OnOpenFile(path string, dirfd int32, oflags uint16) PolicyDecision
	OnWriteBuffer(fd int32, buf []byte) PolicyDecision
	OnNetworkConnect(addr string, port uint16) PolicyDecision
	OnExecve(path string, args []string) PolicyDecision
	OnRandomGet(buf []byte) PolicyDecision
	OnClockGet(clockID uint32) PolicyDecision
}

// AllowAllInterceptor permits local operations while denying outbound network and execve.
type AllowAllInterceptor struct{}

func (AllowAllInterceptor) OnOpenFile(path string, dirfd int32, oflags uint16) PolicyDecision {
	return DecisionAllow
}

func (AllowAllInterceptor) OnWriteBuffer(fd int32, buf []byte) PolicyDecision {
	return DecisionAllow
}

func (AllowAllInterceptor) OnNetworkConnect(addr string, port uint16) PolicyDecision {
	return DecisionDeny
}

func (AllowAllInterceptor) OnExecve(path string, args []string) PolicyDecision {
	return DecisionDeny
}

func (AllowAllInterceptor) OnRandomGet(buf []byte) PolicyDecision {
	return DecisionAllow
}

func (AllowAllInterceptor) OnClockGet(clockID uint32) PolicyDecision {
	return DecisionAllow
}
