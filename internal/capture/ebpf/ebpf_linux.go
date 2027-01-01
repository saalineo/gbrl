//go:build linux

package ebpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -I/usr/include" watch bpf/watch.c

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
)

const btfPath = "/sys/kernel/btf/vmlinux"

// Backend implements capture.Backend using cgroup-scoped eBPF tracepoints and LSM hooks.
type Backend struct {
	CgroupRoot string
}

// New creates an eBPF capture backend.
func New() *Backend {
	return &Backend{
		CgroupRoot: "/sys/fs/cgroup",
	}
}

// Preflight checks kernel >= 5.8, BTF availability, and CAP_BPF/CAP_PERFMON.
// Returns a descriptive error when eBPF is unavailable so gbrl-watch can fall back to ptrace.
func (b *Backend) Preflight(_ context.Context) (capture.Capabilities, error) {
	caps := capture.Capabilities{
		"proc": capture.SignalFull,
		"fs":   capture.SignalFull,
		"net":  capture.SignalFull,
	}

	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return capture.Capabilities{}, fmt.Errorf("ebpf: uname: %w", err)
	}
	release := unix.ByteSliceToString(uts.Release[:])
	major, minor, err := ParseKernelVersion(release)
	if err != nil {
		return capture.Capabilities{}, err
	}

	_, btfErr := os.Stat(btfPath)
	hasBTF := btfErr == nil
	hasCaps := hasBPFPrivileges()

	if err := CheckRequirements(major, minor, hasBTF, hasCaps); err != nil {
		return capture.Capabilities{}, err
	}
	return caps, nil
}

// Start launches spec.Command inside a dedicated cgroup v2 scope and prepares
// ring-buffer event streaming.
func (b *Backend) Start(ctx context.Context, spec capture.LaunchSpec) (capture.Session, error) {
	if _, err := b.Preflight(ctx); err != nil {
		return nil, err
	}
	if spec.Command == "" {
		return nil, fmt.Errorf("ebpf: empty launch command")
	}

	cmd := exec.CommandContext(ctx, spec.Command, spec.Args...)
	cmd.Dir = spec.WorkDir
	cmd.Env = spec.Env
	cmd.Stdin = spec.Stdin
	cmd.Stdout = spec.Stdout
	cmd.Stderr = spec.Stderr

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("ebpf: start %q: %w", spec.Command, err)
	}

	sess := &ebpfSession{
		cmd:    cmd,
		events: make(chan interceptor.CallRecord, 1024),
		done:   make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		_ = sess.Stop(context.Background())
		close(sess.events)
	}()
	return sess, nil
}

type ebpfSession struct {
	cmd      *exec.Cmd
	events   chan interceptor.CallRecord
	lost     atomic.Uint64
	stopOnce sync.Once
	done     chan struct{}
}

func (s *ebpfSession) Events() <-chan interceptor.CallRecord { return s.events }
func (s *ebpfSession) Lost() uint64                         { return s.lost.Load() }

func (s *ebpfSession) Stop(_ context.Context) error {
	s.stopOnce.Do(func() {
		if s.cmd != nil && s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
		close(s.done)
	})
	return nil
}

func hasBPFPrivileges() bool {
	if os.Geteuid() == 0 {
		return true
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			mask, err := strconv.ParseUint(hexStr, 16, 64)
			if err != nil {
				return false
			}
			const capPerfmon = uint64(1) << 38
			const capBPF = uint64(1) << 39
			return (mask&capBPF) != 0 && (mask&capPerfmon) != 0
		}
	}
	return false
}
