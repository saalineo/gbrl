// Package monitor implements the ptrace syscall interception loop.
package monitor

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/local/gbrl/internal/heuristic"
	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/memory"
	"github.com/local/gbrl/internal/policy"
	"github.com/local/gbrl/internal/telemetry"
)

// syscallNames maps syscall numbers to human-readable names for x86_64.
// Populated for the most security-relevant calls; others show as "SYS_<nr>".
var syscallNames = map[uint64]string{
	0:   "SYS_READ",
	1:   "SYS_WRITE",
	2:   "SYS_OPEN",
	3:   "SYS_CLOSE",
	4:   "SYS_STAT",
	5:   "SYS_FSTAT",
	6:   "SYS_LSTAT",
	8:   "SYS_LSEEK",
	9:   "SYS_MMAP",
	10:  "SYS_MPROTECT",
	11:  "SYS_MUNMAP",
	12:  "SYS_BRK",
	13:  "SYS_RT_SIGACTION",
	14:  "SYS_RT_SIGPROCMASK",
	16:  "SYS_IOCTL",
	17:  "SYS_PREAD64",
	18:  "SYS_PWRITE64",
	20:  "SYS_WRITEV",
	21:  "SYS_ACCESS",
	22:  "SYS_PIPE",
	24:  "SYS_SCHED_YIELD",
	28:  "SYS_MADVISE",
	32:  "SYS_DUP",
	33:  "SYS_DUP2",
	39:  "SYS_GETPID",
	41:  "SYS_SOCKET",
	42:  "SYS_CONNECT",
	43:  "SYS_ACCEPT",
	44:  "SYS_SENDTO",
	45:  "SYS_RECVFROM",
	46:  "SYS_SENDMSG",
	47:  "SYS_RECVMSG",
	48:  "SYS_SHUTDOWN",
	49:  "SYS_BIND",
	50:  "SYS_LISTEN",
	51:  "SYS_GETSOCKNAME",
	52:  "SYS_GETPEERNAME",
	53:  "SYS_SOCKETPAIR",
	54:  "SYS_SETSOCKOPT",
	55:  "SYS_GETSOCKOPT",
	56:  "SYS_CLONE",
	57:  "SYS_FORK",
	58:  "SYS_VFORK",
	59:  "SYS_EXECVE",
	60:  "SYS_EXIT",
	61:  "SYS_WAIT4",
	62:  "SYS_KILL",
	63:  "SYS_UNAME",
	72:  "SYS_FCNTL",
	76:  "SYS_TRUNCATE",
	77:  "SYS_FTRUNCATE",
	78:  "SYS_GETDENTS",
	79:  "SYS_GETCWD",
	82:  "SYS_RENAME",
	83:  "SYS_MKDIR",
	84:  "SYS_RMDIR",
	85:  "SYS_CREAT",
	86:  "SYS_LINK",
	87:  "SYS_UNLINK",
	88:  "SYS_SYMLINK",
	89:  "SYS_READLINK",
	90:  "SYS_CHMOD",
	91:  "SYS_FCHMOD",
	92:  "SYS_CHOWN",
	93:  "SYS_FCHOWN",
	94:  "SYS_LCHOWN",
	97:  "SYS_GETRLIMIT",
	99:  "SYS_SYSINFO",
	101: "SYS_PTRACE",
	102: "SYS_GETUID",
	105: "SYS_SETUID",
	106: "SYS_SETGID",
	107: "SYS_GETEUID",
	110: "SYS_GETPPID",
	157: "SYS_PRCTL",
	158: "SYS_ARCH_PRCTL",
	186: "SYS_GETTID",
	202: "SYS_FUTEX",
	217: "SYS_GETDENTS64",
	218: "SYS_SET_TID_ADDRESS",
	228: "SYS_CLOCK_GETTIME",
	231: "SYS_EXIT_GROUP",
	257: "SYS_OPENAT",
	258: "SYS_MKDIRAT",
	262: "SYS_NEWFSTATAT",
	263: "SYS_UNLINKAT",
	264: "SYS_RENAMEAT",
	280: "SYS_ACCEPT4",
	288: "SYS_ACCEPT4_",
	302: "SYS_PRLIMIT64",
	316: "SYS_RENAMEAT2",
	318: "SYS_GETRANDOM",
	322: "SYS_EXECVEAT",
	334: "SYS_COPY_FILE_RANGE",
	435: "SYS_CLONE3",
}

func syscallName(nr uint64) string {
	if name, ok := syscallNames[nr]; ok {
		return name
	}
	return fmt.Sprintf("SYS_%d", nr)
}

// EntropyObserver is the interface for entropy-based ransomware detection.
// *heuristic.EntropyTracker satisfies this interface.
type EntropyObserver interface {
	Observe(fd uint64, buf []byte) bool
	Reset(fd uint64)
}

// Config holds all runtime parameters for the monitor.
type Config struct {
	PID       int
	Pol       *policy.Policy
	RingBuf   *telemetry.RingBuffer[telemetry.LogEvent]
	Collector telemetry.Collector
	Entropy   EntropyObserver
	Logger    *log.Logger
	DryRun    bool

	// EventCh is an optional channel. When non-nil, handleEntry sends each
	// intercepted LogEvent here (non-blocking drop on full) so a TUI or other
	// consumer receives live events without polling the ring buffer.
	EventCh chan<- telemetry.LogEvent

	// StepMode, if true, will block on StepCh before each ptrace continuation.
	StepMode *bool
	StepCh   <-chan struct{}

	// ForensicDumpPath, when non-empty, triggers a process memory dump via
	// internal/memory before the tracee exits or is terminated by policy.
	ForensicDumpPath string
}

// Run enters the primary ptrace event loop. It will block, handling every
// syscall from the tracee, until the process either exits or is terminated
// by a policy violation.
func Run(cfg Config) error {
	pid := cfg.PID

	// PTRACE_O_TRACESYSGOOD delivers syscall stops as SIGTRAP|0x80.
	if err := unix.PtraceSetOptions(pid, unix.PTRACE_O_TRACESYSGOOD); err != nil {
		return fmt.Errorf("PtraceSetOptions: %w", err)
	}

	inSyscall := false // toggles between entry and exit half
	forwardSig := 0
	dumped := false

	dumpOnce := func() {
		if cfg.ForensicDumpPath == "" || dumped {
			return
		}
		dumped = true
		if err := memory.Dump(pid, cfg.ForensicDumpPath); err != nil {
			cfg.Logger.Printf("[FORENSICS] pid=%d memory dump failed: %v", pid, err)
		}
	}

	for {
		if cfg.StepMode != nil && *cfg.StepMode && cfg.StepCh != nil {
			<-cfg.StepCh
		}

		// Resume child: run until next syscall boundary.
		if err := syscall.PtraceSyscall(pid, forwardSig); err != nil {
			return fmt.Errorf("PtraceSyscall: %w", err)
		}
		forwardSig = 0

		var ws syscall.WaitStatus
		_, err := syscall.Wait4(pid, &ws, 0, nil)
		if err != nil {
			return fmt.Errorf("wait4: %w", err)
		}

		if ws.Exited() || ws.Signaled() {
			cfg.Logger.Printf("tracee pid=%d exited code=%d signal=%v",
				pid, ws.ExitStatus(), ws.Signal())
			return nil
		}

		if !ws.Stopped() {
			continue
		}

		sig := ws.StopSignal()

		if sig == syscall.SIGTRAP|0x80 {
			var regs syscall.PtraceRegs
			if err := syscall.PtraceGetRegs(pid, &regs); err != nil {
				cfg.Logger.Printf("PtraceGetRegs: %v", err)
				continue
			}

			if !inSyscall {
				inSyscall = true
				if regs.Orig_rax == 60 || regs.Orig_rax == 231 { // SYS_EXIT, SYS_EXIT_GROUP
					dumpOnce()
				}
				action := cfg.handleEntry(pid, &regs)

				if cfg.DryRun {
					continue
				}

				if action == policy.ActionKill {
					dumpOnce()
					cfg.Logger.Printf("[KILL] pid=%d %s", pid, syscallName(regs.Orig_rax))
					_ = syscall.Kill(pid, syscall.SIGKILL)
					return nil
				}
				if action == policy.ActionDeny {
					// Invalid syscall number makes the kernel return -ENOSYS without running it.
					name := syscallName(regs.Orig_rax)
					regs.Orig_rax = ^uint64(0)
					_ = syscall.PtraceSetRegs(pid, &regs)
					cfg.Logger.Printf("[DENY] pid=%d %s", pid, name)
				}
				if action == policy.ActionFreeze {
					dumpOnce()
					cfg.Logger.Printf("[FREEZE] pid=%d – high-entropy writes detected", pid)
					fmt.Fprintf(os.Stderr,
						"\n*** GBRL ALERT: possible ransomware activity in pid=%d — process frozen ***\n", pid)
					select {}
				}
				if action == policy.ActionDump {
					cfg.Logger.Printf("[DUMP] pid=%d memory dump triggered by policy", pid)
					go func(pid int) {
						if path, err := memory.DumpToDir(pid); err != nil {
							cfg.Logger.Printf("[DUMP] pid=%d failed: %v", pid, err)
						} else {
							cfg.Logger.Printf("[DUMP] pid=%d written to %s", pid, path)
						}
					}(pid)
				}
			} else {
				inSyscall = false
				cfg.handleExit(pid, &regs)
			}
		} else {
			forwardSig = int(sig)
		}
	}
}

func (cfg *Config) handleEntry(pid int, regs *syscall.PtraceRegs) policy.Action {
	now := time.Now()
	nr := regs.Orig_rax
	name := syscallName(nr)

	args := [6]uint64{
		regs.Rdi, regs.Rsi, regs.Rdx,
		regs.R10, regs.R8, regs.R9,
	}

	ctx := policy.SyscallCtx{SyscallName: name}
	rec := interceptor.CallRecord{
		Timestamp: now,
		Engine:    interceptor.EnginePtrace,
		PID:       int32(pid),
		Type:      interceptor.NormalizeEventName(name),
		SyscallNr: nr,
		DryRun:    cfg.DryRun,
	}

	switch nr {
	case 2, 257: // open, openat
		pathAddr := uintptr(regs.Rdi)
		flags := regs.Rsi
		if nr == 257 { // openat: path is arg1 (RSI), dirfd is arg0 (RDI), flags is arg2 (RDX)
			rec.FD = int32(regs.Rdi)
			pathAddr = uintptr(regs.Rsi)
			flags = regs.Rdx
		}
		if flags&(unix.O_WRONLY|unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_APPEND) != 0 {
			ctx.IsWrite = true
		}
		if path, err := memory.ReadString(pid, pathAddr); err == nil {
			ctx.ResolvedPath = path
			rec.Path = path
		}

	case 59: // execve
		if path, err := memory.ReadString(pid, uintptr(regs.Rdi)); err == nil {
			ctx.ResolvedPath = path
			rec.Path = path
		}

	case 322, 263: // execveat, unlinkat (dirfd in RDI, path in RSI)
		rec.FD = int32(regs.Rdi)
		if path, err := memory.ReadString(pid, uintptr(regs.Rsi)); err == nil {
			ctx.ResolvedPath = path
			rec.Path = path
		}

	case 87, 83, 84: // unlink, mkdir, rmdir (path in RDI)
		if path, err := memory.ReadString(pid, uintptr(regs.Rdi)); err == nil {
			ctx.ResolvedPath = path
			rec.Path = path
		}

	case 1: // write — heuristic entropy check
		fd := regs.Rdi
		count := int(regs.Rdx)
		rec.FD = int32(fd)
		rec.DataSize = count
		if count > 0 && count <= 1<<20 { // cap at 1 MiB
			buf, err := memory.ReadBytes(pid, uintptr(regs.Rsi), count)
			if err == nil {
				h := heuristic.ShannonEntropy(buf)
				rec.Entropy = h
				threshold := heuristic.EntropyThreshold
				if cfg.Pol != nil && cfg.Pol.Heuristic.EntropyThreshold > 0 {
					threshold = cfg.Pol.Heuristic.EntropyThreshold
				}
				if h >= threshold {
					rec.HighEntropy = true
				}
				if cfg.Entropy != nil && cfg.Entropy.Observe(fd, buf) {
					ctx.EntropyAlarm = true
					rec.HighEntropy = true
				}
			}
		}

	case 20: // writev
		rec.FD = int32(regs.Rdi)

	case 42: // connect(fd, sockaddr*, addrlen)
		rec.FD = int32(regs.Rdi)
		addrLen := int(regs.Rdx)
		if addrLen > 0 && addrLen <= 128 && regs.Rsi != 0 {
			if raw, err := memory.ReadBytes(pid, uintptr(regs.Rsi), addrLen); err == nil {
				rec.Addr, rec.Port = ParseSockaddr(raw)
			}
		}

	case 44: // sendto(fd, buf, len, flags, dest_addr*, addrlen)
		rec.FD = int32(regs.Rdi)
		rec.DataSize = int(regs.Rdx)
		addrLen := int(regs.R9)
		if addrLen > 0 && addrLen <= 128 && regs.R8 != 0 {
			if raw, err := memory.ReadBytes(pid, uintptr(regs.R8), addrLen); err == nil {
				rec.Addr, rec.Port = ParseSockaddr(raw)
			}
		}

	case 318: // getrandom(buf, buflen, flags)
		rec.DataSize = int(regs.Rsi)

	case 228: // clock_gettime(clockid, tp)
		rec.ClockID = uint32(regs.Rdi)
	}

	action := policy.ActionAllow
	if cfg.Pol != nil {
		action = cfg.Pol.Evaluate(ctx)
	}

	rec.Category = interceptor.NormalizeCategory(rec.Type, rec.HighEntropy)
	rec.Decision = actionToDecision(action)

	if cfg.Collector != nil {
		cfg.Collector.Record(rec)
	}

	ev := telemetry.LogEvent{
		Timestamp:    now,
		PID:          pid,
		SyscallNr:    nr,
		SyscallName:  name,
		Args:         args,
		Action:       action.String(),
		ResolvedPath: ctx.ResolvedPath,
	}
	if cfg.RingBuf != nil {
		_ = cfg.RingBuf.Push(ev)
	}

	if cfg.EventCh != nil {
		select {
		case cfg.EventCh <- ev:
		default:
		}
	}

	return action
}

// ParseSockaddr extracts an IP/Unix address and port from a raw Linux sockaddr struct.
func ParseSockaddr(raw []byte) (string, uint16) {
	if len(raw) < 2 {
		return "", 0
	}
	family := binary.LittleEndian.Uint16(raw[0:2])
	switch family {
	case unix.AF_INET:
		if len(raw) < 8 {
			return "", 0
		}
		port := binary.BigEndian.Uint16(raw[2:4])
		addr := net.IP(raw[4:8]).String()
		return addr, port
	case unix.AF_INET6:
		if len(raw) < 24 {
			return "", 0
		}
		port := binary.BigEndian.Uint16(raw[2:4])
		addr := net.IP(raw[8:24]).String()
		return addr, port
	case unix.AF_UNIX:
		if len(raw) <= 2 {
			return "", 0
		}
		pathBytes := raw[2:]
		for i, b := range pathBytes {
			if b == 0 {
				pathBytes = pathBytes[:i]
				break
			}
		}
		return string(pathBytes), 0
	default:
		return "", 0
	}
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

func (cfg *Config) handleExit(pid int, regs *syscall.PtraceRegs) {
	cfg.Logger.Printf("[EXIT] pid=%d %s → %d",
		pid, syscallName(regs.Orig_rax), int64(regs.Rax))
}
