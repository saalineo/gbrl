package executor

import (
	"time"

	"github.com/local/gbrl/internal/heuristic"
	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/policy"
	"github.com/local/gbrl/internal/telemetry"
)

// RecordingInterceptor satisfies interceptor.SyscallInterceptor for the WASM
// sandbox. It evaluates every WASI call against policy.Policy and
// heuristic.EntropyTracker, then records a normalized CallRecord to Collector.
type RecordingInterceptor struct {
	Pol       *policy.Policy
	Entropy   *heuristic.EntropyTracker
	Collector telemetry.Collector
	PID       int32
	DryRun    bool
}

// NewRecordingInterceptor constructs a RecordingInterceptor. If entropy is nil
// and pol specifies heuristic parameters, a matching EntropyTracker is created.
func NewRecordingInterceptor(
	pol *policy.Policy,
	entropy *heuristic.EntropyTracker,
	collector telemetry.Collector,
	dryRun bool,
) *RecordingInterceptor {
	if entropy == nil && pol != nil {
		threshold := pol.Heuristic.EntropyThreshold
		if threshold <= 0 {
			threshold = heuristic.EntropyThreshold
		}
		maxHits := pol.Heuristic.MaxHighEntropyWrites
		if maxHits <= 0 {
			maxHits = 5
		}
		entropy = heuristic.NewEntropyTracker(threshold, maxHits)
	}
	return &RecordingInterceptor{
		Pol:       pol,
		Entropy:   entropy,
		Collector: collector,
		DryRun:    dryRun,
	}
}

func (r *RecordingInterceptor) evalAndRecord(
	sysName string,
	resolvedPath string,
	entropyAlarm bool,
	rec interceptor.CallRecord,
) interceptor.PolicyDecision {
	action := policy.ActionAllow
	if r.Pol != nil {
		action = r.Pol.Evaluate(policy.SyscallCtx{
			SyscallName:  sysName,
			ResolvedPath: resolvedPath,
			EntropyAlarm: entropyAlarm,
		})
		if action == policy.ActionAllow {
			norm := interceptor.NormalizeEventName(sysName)
			if norm != sysName {
				action = r.Pol.Evaluate(policy.SyscallCtx{
					SyscallName:  norm,
					ResolvedPath: resolvedPath,
					EntropyAlarm: entropyAlarm,
				})
			}
		}
	}

	decision := actionToDecision(action)
	rec.Timestamp = time.Now()
	rec.Engine = interceptor.EngineWASM
	rec.PID = r.PID
	rec.Type = interceptor.NormalizeEventName(sysName)
	rec.Category = interceptor.NormalizeCategory(rec.Type, rec.HighEntropy)
	rec.Decision = decision
	rec.DryRun = r.DryRun

	if r.Collector != nil {
		r.Collector.Record(rec)
	}
	if r.DryRun {
		return interceptor.DecisionAllow
	}
	return decision
}

// OnOpenFile evaluates WASI path_open against the filesystem policy and logs it.
func (r *RecordingInterceptor) OnOpenFile(path string, dirfd int32, oflags uint16) interceptor.PolicyDecision {
	return r.evalAndRecord("SYS_OPENAT", path, false, interceptor.CallRecord{
		Path: path,
		FD:   dirfd,
	})
}

// OnWriteBuffer evaluates WASI fd_write with EntropyTracker and logs it.
func (r *RecordingInterceptor) OnWriteBuffer(fd int32, buf []byte) interceptor.PolicyDecision {
	h := heuristic.ShannonEntropy(buf)
	threshold := heuristic.EntropyThreshold
	if r.Pol != nil && r.Pol.Heuristic.EntropyThreshold > 0 {
		threshold = r.Pol.Heuristic.EntropyThreshold
	}
	high := h >= threshold

	alarm := false
	if r.Entropy != nil && r.Entropy.Observe(uint64(fd), buf) {
		alarm = true
		high = true
	}

	return r.evalAndRecord("SYS_WRITE", "", alarm, interceptor.CallRecord{
		FD:          fd,
		DataSize:    len(buf),
		Entropy:     h,
		HighEntropy: high,
	})
}

// OnNetworkConnect evaluates WASI sock_connect and logs the target endpoint.
func (r *RecordingInterceptor) OnNetworkConnect(addr string, port uint16) interceptor.PolicyDecision {
	return r.evalAndRecord("SYS_CONNECT", "", false, interceptor.CallRecord{
		Addr: addr,
		Port: port,
	})
}

// OnExecve evaluates WASI proc_spawn/execve and logs the target binary and args.
func (r *RecordingInterceptor) OnExecve(path string, args []string) interceptor.PolicyDecision {
	argsCopy := make([]string, len(args))
	copy(argsCopy, args)
	return r.evalAndRecord("SYS_EXECVE", path, false, interceptor.CallRecord{
		Path: path,
		Args: argsCopy,
	})
}

// OnRandomGet evaluates WASI random_get and logs the requested byte count.
func (r *RecordingInterceptor) OnRandomGet(buf []byte) interceptor.PolicyDecision {
	return r.evalAndRecord("SYS_GETRANDOM", "", false, interceptor.CallRecord{
		DataSize: len(buf),
	})
}

// OnClockGet evaluates WASI clock_time_get and logs the clock ID.
func (r *RecordingInterceptor) OnClockGet(clockID uint32) interceptor.PolicyDecision {
	return r.evalAndRecord("SYS_CLOCK_GETTIME", "", false, interceptor.CallRecord{
		ClockID: clockID,
	})
}

func actionToDecision(a policy.Action) interceptor.PolicyDecision {
	switch a {
	case policy.ActionAllow:
		return interceptor.DecisionAllow
	case policy.ActionKill:
		return interceptor.DecisionKill
	case policy.ActionFreeze:
		return interceptor.DecisionFreeze
	case policy.ActionDeny:
		return interceptor.DecisionDeny
	case policy.ActionDump:
		return interceptor.DecisionDump
	default:
		return interceptor.DecisionAllow
	}
}
