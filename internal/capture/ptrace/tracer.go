//go:build linux && amd64

// Package ptrace implements a Linux ptrace-based capture.Backend and capture.Session.
package ptrace

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
	"golang.org/x/sys/unix"
)

const (
	defaultYamaScopePath = "/proc/sys/kernel/yama/ptrace_scope"
	defaultStatusPath    = "/proc/self/status"
	defaultEventBufSize  = 1024

	ptraceOptions = unix.PTRACE_O_TRACESYSGOOD |
		unix.PTRACE_O_TRACEFORK |
		unix.PTRACE_O_TRACEVFORK |
		unix.PTRACE_O_TRACECLONE |
		unix.PTRACE_O_TRACEEXEC |
		unix.PTRACE_O_TRACESECCOMP |
		unix.PTRACE_O_EXITKILL

	ptraceOptionsNoSeccomp = unix.PTRACE_O_TRACESYSGOOD |
		unix.PTRACE_O_TRACEFORK |
		unix.PTRACE_O_TRACEVFORK |
		unix.PTRACE_O_TRACECLONE |
		unix.PTRACE_O_TRACEEXEC |
		unix.PTRACE_O_EXITKILL
)

// Compile-time interface checks.
var (
	_ capture.Backend = (*Tracer)(nil)
	_ capture.Session = (*Session)(nil)
)

// threadState tracks per-TID syscall entry/exit pairing and process identity.
type threadState struct {
	tid            int
	tgid           int
	ppid           int
	inited         bool
	awaitingExit   bool
	pendingSyscall *interceptor.CallRecord
}

// Tracer is a Linux ptrace capture.Backend.
type Tracer struct {
	yamaScopePath string
	statusPath    string
}

// New returns a Tracer configured with standard Linux procfs paths.
func New() *Tracer {
	return &Tracer{
		yamaScopePath: defaultYamaScopePath,
		statusPath:    defaultStatusPath,
	}
}

// Preflight verifies host ptrace permissions (/proc/sys/kernel/yama/ptrace_scope)
// and kernel seccomp support, returning the resulting telemetry Capabilities.
func (t *Tracer) Preflight(ctx context.Context) (capture.Capabilities, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	scope, err := readYamaPtraceScope(t.yamaScopePath)
	if err != nil {
		return nil, err
	}
	if scope >= 3 || (scope == 2 && os.Geteuid() != 0) {
		return nil, fmt.Errorf("ptrace: yama ptrace_scope=%d prohibits unprivileged tracing", scope)
	}

	seccompSupported, err := checkSeccompSupport(t.statusPath)
	if err != nil {
		return nil, err
	}

	level := capture.SignalPartial
	if seccompSupported {
		level = capture.SignalFull
	}
	return capture.Capabilities{
		"fs":   level,
		"net":  level,
		"proc": level,
	}, nil
}

// Start launches spec.Command under ptrace on a dedicated, OS-thread-locked goroutine.
func (t *Tracer) Start(ctx context.Context, spec capture.LaunchSpec) (capture.Session, error) {
	if spec.Command == "" {
		return nil, errors.New("ptrace: launch command must not be empty")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithCancel(ctx)
	s := &Session{
		events:       make(chan interceptor.CallRecord, defaultEventBufSize),
		done:         make(chan struct{}),
		cancel:       cancel,
		blockEvasion: spec.BlockEvasion || spec.Profile == "balanced" || spec.Profile == "strict",
	}

	started := make(chan error, 1)
	go s.runTracer(runCtx, spec, started)

	if err := <-started; err != nil {
		cancel()
		return nil, err
	}
	return s, nil
}

// Session represents an active ptrace-monitored process tree.
type Session struct {
	events       chan interceptor.CallRecord
	lost         atomic.Uint64
	pgid         atomic.Int64
	done         chan struct{}
	cancel       context.CancelFunc
	stopOnce     sync.Once
	blockEvasion bool
}

// Events returns the channel of captured syscall records.
func (s *Session) Events() <-chan interceptor.CallRecord {
	return s.events
}

// Lost returns the number of events dropped due to a full event buffer.
func (s *Session) Lost() uint64 {
	return s.lost.Load()
}

// Stop terminates the traced process group and waits for the tracer loop to exit.
func (s *Session) Stop(ctx context.Context) error {
	s.stopOnce.Do(func() {
		s.cancel()
		if pgid := int(s.pgid.Load()); pgid > 0 {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
	})

	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Session) emit(rec interceptor.CallRecord) {
	select {
	case s.events <- rec:
	default:
		s.lost.Add(1)
	}
}

func (s *Session) runTracer(ctx context.Context, spec capture.LaunchSpec, started chan<- error) {
	// Ptrace requires all wait/ptrace calls for a tracee to originate from the
	// same OS thread that attached or forked the tracee.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(s.done)
	defer close(s.events)

	cmd := exec.CommandContext(ctx, spec.Command, spec.Args...)
	cmd.Dir = spec.WorkDir
	if len(spec.Env) > 0 {
		cmd.Env = spec.Env
	}
	if spec.Stdin != nil {
		cmd.Stdin = spec.Stdin
	}
	if spec.Stdout != nil {
		cmd.Stdout = spec.Stdout
	}
	if spec.Stderr != nil {
		cmd.Stderr = spec.Stderr
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Ptrace:  true,
		Setpgid: true,
	}

	if err := cmd.Start(); err != nil {
		started <- fmt.Errorf("ptrace: start %q: %w", spec.Command, err)
		return
	}

	rootPID := cmd.Process.Pid
	s.pgid.Store(int64(rootPID))
	defer func() {
		_ = syscall.Kill(-rootPID, syscall.SIGKILL)
	}()
	started <- nil

	var ws unix.WaitStatus
	if _, err := unix.Wait4(rootPID, &ws, syscall.WALL, nil); err != nil {
		return
	}

	if err := unix.PtraceSetOptions(rootPID, ptraceOptions); errors.Is(err, unix.EINVAL) {
		_ = unix.PtraceSetOptions(rootPID, ptraceOptionsNoSeccomp)
	}

	threads := map[int]*threadState{
		rootPID: {
			tid:    rootPID,
			tgid:   rootPID,
			ppid:   os.Getpid(),
			inited: true,
		},
	}

	// Normal execution uses PtraceCont; PtraceSyscall is used once per
	// PTRACE_EVENT_SECCOMP to capture the syscall return value on exit.
	_ = unix.PtraceCont(rootPID, 0)

	for len(threads) > 0 {
		if ctx.Err() != nil {
			_ = syscall.Kill(-rootPID, syscall.SIGKILL)
			return
		}

		wpid, err := unix.Wait4(-1, &ws, syscall.WALL, nil)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}

		if ws.Exited() || ws.Signaled() {
			delete(threads, wpid)
			continue
		}

		if !ws.Stopped() {
			continue
		}

		forwardSig, stepExit := s.handleStoppedThread(threads, wpid, ws)
		if stepExit {
			_ = unix.PtraceSyscall(wpid, forwardSig)
		} else {
			_ = unix.PtraceCont(wpid, forwardSig)
		}
	}
}

// handleStoppedThread updates per-thread ptrace state for a stopped tracee
// and returns (forwardSig, stepExit). When stepExit is true, the caller
// resumes with PtraceSyscall to catch the syscall exit; otherwise PtraceCont.
func (s *Session) handleStoppedThread(threads map[int]*threadState, wpid int, ws unix.WaitStatus) (int, bool) {
	st, known := threads[wpid]
	if !known {
		// Child's initial SIGSTOP can arrive before the parent's FORK/CLONE event.
		st = &threadState{
			tid:  wpid,
			tgid: wpid,
		}
		threads[wpid] = st
	}

	sig := ws.StopSignal()
	if !st.inited && sig == unix.SIGSTOP {
		st.inited = true
		return 0, st.awaitingExit
	}

	if sig == unix.SIGTRAP|0x80 {
		if st.awaitingExit {
			s.handleSyscallExit(st, wpid)
		}
		return 0, false
	}

	if sig == unix.SIGTRAP {
		cause := ws.TrapCause()
		switch cause {
		case unix.PTRACE_EVENT_FORK, unix.PTRACE_EVENT_VFORK, unix.PTRACE_EVENT_CLONE:
			if msg, err := unix.PtraceGetEventMsg(wpid); err == nil && msg > 0 {
				registerChildThread(threads, st, int(msg), cause == unix.PTRACE_EVENT_CLONE)
			}
			return 0, st.awaitingExit
		case unix.PTRACE_EVENT_EXEC:
			if msg, err := unix.PtraceGetEventMsg(wpid); err == nil && msg > 0 {
				migrateExecThread(threads, wpid, int(msg))
			}
			st = threads[wpid]
			return 0, st != nil && st.awaitingExit
		case unix.PTRACE_EVENT_SECCOMP:
			s.handleSeccompStop(st, wpid)
			return 0, true
		case 0:
			return 0, st.awaitingExit
		}
	}

	// Forward real signals (SIGINT, SIGTERM, SIGCHLD, etc.) without swallowing them.
	return int(sig), st.awaitingExit
}

func (s *Session) handleSeccompStop(st *threadState, wpid int) {
	var regs unix.PtraceRegs
	if err := unix.PtraceGetRegs(wpid, &regs); err != nil {
		st.awaitingExit = false
		st.pendingSyscall = nil
		return
	}
	rec := decodeSyscallEntry(wpid, &regs, st)
	if s.blockEvasion {
		if denyErrno := evasionDenyErrno(&regs, st); denyErrno != 0 {
			regs.Orig_rax = ^uint64(0)
			regs.Rax = ^uint64(denyErrno - 1)
			if err := unix.PtraceSetRegs(wpid, &regs); err == nil {
				rec.Decision = interceptor.DecisionDeny
				rec.Errno = int32(denyErrno)
				rec.Result = -int64(denyErrno)
			}
		}
	}
	st.awaitingExit = true
	st.pendingSyscall = &rec
}

func evasionDenyErrno(regs *unix.PtraceRegs, st *threadState) unix.Errno {
	switch regs.Orig_rax {
	case unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER:
		return unix.ENOSYS
	case unix.SYS_PTRACE, unix.SYS_BPF, unix.SYS_KEXEC_LOAD, unix.SYS_KEXEC_FILE_LOAD:
		return unix.EPERM
	case unix.SYS_PROCESS_VM_READV:
		targetPID := int(int32(regs.Rdi))
		if st == nil || targetPID != st.tgid {
			return unix.EPERM
		}
	}
	return 0
}

func (s *Session) handleSyscallExit(st *threadState, wpid int) {
	pending := st.pendingSyscall
	st.awaitingExit = false
	st.pendingSyscall = nil
	if pending == nil {
		return
	}

	var regs unix.PtraceRegs
	if err := unix.PtraceGetRegs(wpid, &regs); err == nil {
		res := int64(regs.Rax)
		pending.Result = res
		if res < 0 && res >= -4095 {
			pending.Errno = int32(-res)
		}
	}
	s.emit(*pending)
}

func registerChildThread(threads map[int]*threadState, parent *threadState, childTID int, isClone bool) {
	tgid := childTID
	ppid := parent.tgid
	if isClone {
		tgid = parent.tgid
		ppid = parent.ppid
	}

	if child, exists := threads[childTID]; exists {
		child.tgid = tgid
		child.ppid = ppid
		return
	}
	threads[childTID] = &threadState{
		tid:  childTID,
		tgid: tgid,
		ppid: ppid,
	}
}

func migrateExecThread(threads map[int]*threadState, newTID, oldTID int) {
	if oldTID == newTID {
		if st, ok := threads[newTID]; ok {
			st.tgid = newTID
			st.inited = true
		}
		return
	}

	if oldState, ok := threads[oldTID]; ok {
		delete(threads, oldTID)
		oldState.tid = newTID
		oldState.tgid = newTID
		oldState.inited = true
		threads[newTID] = oldState
		return
	}

	if st, ok := threads[newTID]; ok {
		st.tgid = newTID
		st.inited = true
		return
	}

	threads[newTID] = &threadState{
		tid:    newTID,
		tgid:   newTID,
		inited: true,
	}
}

func readYamaPtraceScope(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("ptrace: read %q: %w", path, err)
	}
	scope, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, fmt.Errorf("ptrace: parse %q: %w", path, err)
	}
	return scope, nil
}

func checkSeccompSupport(statusPath string) (bool, error) {
	// PR_GET_SECCOMP returns >= 0 when CONFIG_SECCOMP is enabled, or EINVAL otherwise.
	if _, err := unix.PrctlRetInt(unix.PR_GET_SECCOMP, 0, 0, 0, 0); err == nil {
		return true, nil
	} else if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) {
		return false, fmt.Errorf("ptrace: prctl PR_GET_SECCOMP: %w", err)
	}

	f, err := os.Open(statusPath)
	if err != nil {
		return false, fmt.Errorf("ptrace: open %q: %w", statusPath, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "Seccomp:") {
			return true, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return false, fmt.Errorf("ptrace: scan %q: %w", statusPath, err)
	}
	return false, nil
}
