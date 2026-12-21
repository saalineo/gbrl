package interceptor

import (
	"time"

	"github.com/local/gbrl/internal/heuristic"
)

// RecordingInterceptor wraps a SyscallInterceptor, normalizing every hook call
// into a CallRecord and forwarding it to a Recorder. When DryRun is true, it
// records the inner interceptor's decision on the CallRecord but returns
// DecisionAllow so guest execution is never blocked.
type RecordingInterceptor struct {
	Inner            SyscallInterceptor
	Recorder         Recorder
	Engine           EngineType
	PID              int32
	DryRun           bool
	EntropyThreshold float64
}

func (r *RecordingInterceptor) inner() SyscallInterceptor {
	if r.Inner == nil {
		return AllowAllInterceptor{}
	}
	return r.Inner
}

func (r *RecordingInterceptor) engine() EngineType {
	if r.Engine == "" {
		return EngineWASM
	}
	return r.Engine
}

func (r *RecordingInterceptor) threshold() float64 {
	if r.EntropyThreshold <= 0 {
		return heuristic.EntropyThreshold
	}
	return r.EntropyThreshold
}

func (r *RecordingInterceptor) emit(rec CallRecord) PolicyDecision {
	rec.Timestamp = time.Now()
	rec.Engine = r.engine()
	rec.PID = r.PID
	rec.Type = NormalizeEventName(rec.Type)
	if rec.Category == "" {
		rec.Category = NormalizeCategory(rec.Type, rec.HighEntropy)
	}
	rec.DryRun = r.DryRun

	if r.Recorder != nil {
		r.Recorder.Record(rec)
	}
	if r.DryRun {
		return DecisionAllow
	}
	return rec.Decision
}

// OnOpenFile records and delegates path_open calls.
func (r *RecordingInterceptor) OnOpenFile(path string, dirfd int32, oflags uint16) PolicyDecision {
	decision := r.inner().OnOpenFile(path, dirfd, oflags)
	return r.emit(CallRecord{
		Category: CategoryFilesystem,
		Type:     "openat",
		Path:     path,
		FD:       dirfd,
		Decision: decision,
	})
}

// OnWriteBuffer records write size, computes Shannon entropy, and delegates fd_write calls.
func (r *RecordingInterceptor) OnWriteBuffer(fd int32, buf []byte) PolicyDecision {
	decision := r.inner().OnWriteBuffer(fd, buf)
	h := heuristic.ShannonEntropy(buf)
	high := h >= r.threshold()
	return r.emit(CallRecord{
		Category:    NormalizeCategory("write", high),
		Type:        "write",
		FD:          fd,
		DataSize:    len(buf),
		Entropy:     h,
		HighEntropy: high,
		Decision:    decision,
	})
}

// OnNetworkConnect records and delegates sock_connect calls.
func (r *RecordingInterceptor) OnNetworkConnect(addr string, port uint16) PolicyDecision {
	decision := r.inner().OnNetworkConnect(addr, port)
	return r.emit(CallRecord{
		Category: CategoryNetwork,
		Type:     "connect",
		Addr:     addr,
		Port:     port,
		Decision: decision,
	})
}

// OnExecve records and delegates proc_spawn/execve calls.
func (r *RecordingInterceptor) OnExecve(path string, args []string) PolicyDecision {
	decision := r.inner().OnExecve(path, args)
	argsCopy := make([]string, len(args))
	copy(argsCopy, args)
	return r.emit(CallRecord{
		Category: CategoryProcess,
		Type:     "execve",
		Path:     path,
		Args:     argsCopy,
		Decision: decision,
	})
}

// OnRandomGet records and delegates random_get calls.
func (r *RecordingInterceptor) OnRandomGet(buf []byte) PolicyDecision {
	decision := r.inner().OnRandomGet(buf)
	return r.emit(CallRecord{
		Category: CategoryEntropyCrypto,
		Type:     "random_get",
		DataSize: len(buf),
		Decision: decision,
	})
}

// OnClockGet records and delegates clock_time_get calls.
func (r *RecordingInterceptor) OnClockGet(clockID uint32) PolicyDecision {
	decision := r.inner().OnClockGet(clockID)
	return r.emit(CallRecord{
		Category: CategoryTiming,
		Type:     "clock_time_get",
		ClockID:  clockID,
		Decision: decision,
	})
}
