//go:build linux && amd64

package linux

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// evalSeccompBPF evaluates a classic BPF seccomp filter against a 64-byte seccomp_data buffer.
func evalSeccompBPF(t *testing.T, filter []unix.SockFilter, arch, nr uint32, arg1 uint64) uint32 {
	t.Helper()

	var data [64]byte
	binary.LittleEndian.PutUint32(data[seccompDataOffsetNR:], nr)
	binary.LittleEndian.PutUint32(data[seccompDataOffsetArch:], arch)
	binary.LittleEndian.PutUint64(data[16+8:], arg1)

	var acc uint32
	for pc := 0; pc < len(filter); {
		ins := filter[pc]
		switch ins.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			acc = binary.LittleEndian.Uint32(data[ins.K:])
			pc++
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if acc == ins.K {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			if acc >= ins.K {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JA:
			pc += 1 + int(ins.K)
		case unix.BPF_RET | unix.BPF_K:
			return ins.K
		default:
			t.Fatalf("unexpected BPF instruction at pc=%d: %+v", pc, ins)
		}
	}
	t.Fatal("BPF program exited without RET")
	return 0
}

func TestBuildTraceSeccompFilter_InstructionCountAndActions(t *testing.T) {
	filter := BuildTraceSeccompFilter()
	wantLen := 4 + len(tracedSyscalls) + 2 + len(benignIoctlRequests) + 1 + 3
	if len(filter) != wantLen {
		t.Fatalf("len(filter) = %d, want %d", len(filter), wantLen)
	}
	if len(filter) > 4096 {
		t.Fatalf("BPF filter exceeds classic BPF limit: %d", len(filter))
	}

	// Non-x86_64 architecture must be rejected.
	if got := evalSeccompBPF(t, filter, unix.AUDIT_ARCH_I386, unix.SYS_READ, 0); got != unix.SECCOMP_RET_KILL_PROCESS {
		t.Fatalf("AUDIT_ARCH_I386 = %#x, want SECCOMP_RET_KILL_PROCESS (%#x)", got, unix.SECCOMP_RET_KILL_PROCESS)
	}

	// x32 ABI syscall under x86_64 must be rejected.
	x32Read := uint32(x32SyscallBit | unix.SYS_READ)
	if got := evalSeccompBPF(t, filter, unix.AUDIT_ARCH_X86_64, x32Read, 0); got != unix.SECCOMP_RET_KILL_PROCESS {
		t.Fatalf("x32 syscall %#x = %#x, want SECCOMP_RET_KILL_PROCESS (%#x)", x32Read, got, unix.SECCOMP_RET_KILL_PROCESS)
	}

	// Traced syscalls must return SECCOMP_RET_TRACE.
	for _, nr := range tracedSyscalls {
		if got := evalSeccompBPF(t, filter, unix.AUDIT_ARCH_X86_64, nr, 0); got != unix.SECCOMP_RET_TRACE {
			t.Fatalf("traced syscall %d = %#x, want SECCOMP_RET_TRACE (%#x)", nr, got, unix.SECCOMP_RET_TRACE)
		}
	}

	// Benign ioctl (TCGETS) must be allowed; TIOCSTI (0x5412) must be traced.
	if got := evalSeccompBPF(t, filter, unix.AUDIT_ARCH_X86_64, unix.SYS_IOCTL, ioctlTCGETS); got != unix.SECCOMP_RET_ALLOW {
		t.Fatalf("ioctl(TCGETS) = %#x, want SECCOMP_RET_ALLOW (%#x)", got, unix.SECCOMP_RET_ALLOW)
	}
	if got := evalSeccompBPF(t, filter, unix.AUDIT_ARCH_X86_64, unix.SYS_IOCTL, 0x5412); got != unix.SECCOMP_RET_TRACE {
		t.Fatalf("ioctl(TIOCSTI) = %#x, want SECCOMP_RET_TRACE (%#x)", got, unix.SECCOMP_RET_TRACE)
	}

	// Unlisted syscalls must be allowed.
	for _, nr := range []uint32{unix.SYS_READ, unix.SYS_WRITE, unix.SYS_EXIT_GROUP} {
		if got := evalSeccompBPF(t, filter, unix.AUDIT_ARCH_X86_64, nr, 0); got != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("unlisted syscall %d = %#x, want SECCOMP_RET_ALLOW (%#x)", nr, got, unix.SECCOMP_RET_ALLOW)
		}
	}
}

func TestBuildBlockSeccompFilter_Actions(t *testing.T) {
	filter := BuildBlockSeccompFilter()
	wantEnosys := unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
	wantEperm := unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)

	for _, nr := range enosysBlockedSyscalls {
		if got := evalSeccompBPF(t, filter, unix.AUDIT_ARCH_X86_64, nr, 0); got != wantEnosys {
			t.Fatalf("syscall %d = %#x, want SECCOMP_RET_ERRNO|ENOSYS (%#x)", nr, got, wantEnosys)
		}
	}
	for _, nr := range epermBlockedSyscalls {
		if got := evalSeccompBPF(t, filter, unix.AUDIT_ARCH_X86_64, nr, 0); got != wantEperm {
			t.Fatalf("syscall %d = %#x, want SECCOMP_RET_ERRNO|EPERM (%#x)", nr, got, wantEperm)
		}
	}
	if got := evalSeccompBPF(t, filter, unix.AUDIT_ARCH_X86_64, unix.SYS_READ, 0); got != unix.SECCOMP_RET_ALLOW {
		t.Fatalf("SYS_READ = %#x, want SECCOMP_RET_ALLOW", got)
	}
}
