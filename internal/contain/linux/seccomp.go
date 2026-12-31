//go:build linux && amd64

// Package linux provides Linux containment and seccomp-bpf primitives.
package linux

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// x32SyscallBit is set on x32 ABI syscall numbers under AUDIT_ARCH_X86_64.
	x32SyscallBit = 0x40000000

	// seccomp_data offsets on little-endian x86_64.
	seccompDataOffsetNR   = 0
	seccompDataOffsetArch = 4
	seccompDataOffsetArg1 = 24 // low 32 bits of args[1]

	// Common benign TTY/FD ioctl requests allowed without ptrace overhead.
	ioctlTCGETS     = 0x5401
	ioctlTIOCGPGRP  = 0x540f
	ioctlTIOCGWINSZ = 0x5413
	ioctlFIONREAD   = 0x541b
	ioctlFIONBIO    = 0x5421
	ioctlFIOCLEX    = 0x5451
)

var tracedSyscalls = []uint32{
	unix.SYS_OPEN,
	unix.SYS_OPENAT,
	unix.SYS_OPENAT2,
	unix.SYS_EXECVE,
	unix.SYS_EXECVEAT,
	unix.SYS_SOCKET,
	unix.SYS_CONNECT,
	unix.SYS_SENDTO,
	unix.SYS_SENDMSG,
	unix.SYS_SENDMMSG,
	unix.SYS_UNLINKAT,
	unix.SYS_RENAMEAT2,
	unix.SYS_IO_URING_SETUP,
	unix.SYS_IO_URING_ENTER,
	unix.SYS_IO_URING_REGISTER,
	unix.SYS_PTRACE,
	unix.SYS_BPF,
	unix.SYS_KEXEC_LOAD,
	unix.SYS_KEXEC_FILE_LOAD,
	unix.SYS_PROCESS_VM_READV,
}

var enosysBlockedSyscalls = []uint32{
	unix.SYS_IO_URING_SETUP,
	unix.SYS_IO_URING_ENTER,
	unix.SYS_IO_URING_REGISTER,
}

var epermBlockedSyscalls = []uint32{
	unix.SYS_PTRACE,
	unix.SYS_BPF,
	unix.SYS_KEXEC_LOAD,
	unix.SYS_KEXEC_FILE_LOAD,
	unix.SYS_PROCESS_VM_READV,
}

var benignIoctlRequests = []uint32{
	ioctlTCGETS,
	ioctlTIOCGPGRP,
	ioctlTIOCGWINSZ,
	ioctlFIONREAD,
	ioctlFIONBIO,
	ioctlFIOCLEX,
}

// BuildTraceSeccompFilter constructs a classic BPF (cBPF) seccomp filter for
// x86_64 that rejects non-x86_64 architectures and x32 ABI syscalls, returns
// SECCOMP_RET_TRACE for security-relevant syscalls (and non-benign ioctls),
// and returns SECCOMP_RET_ALLOW for all other syscalls.
func BuildTraceSeccompFilter() []unix.SockFilter {
	// Layout:
	//   [0..1]   load arch, jeq AUDIT_ARCH_X86_64 -> +1, else -> kill
	//   [2..3]   load nr, jge x32SyscallBit -> kill, else -> +1
	//   [4..4+N-1] tracedSyscalls checks (jeq nr -> trace)
	//   [ioctl check + benign ioctl checks -> allow, else -> trace]
	//   [allow]  RET SECCOMP_RET_ALLOW
	//   [trace]  RET SECCOMP_RET_TRACE
	//   [kill]   RET SECCOMP_RET_KILL_PROCESS
	nTraced := len(tracedSyscalls)
	nBenignIoctl := len(benignIoctlRequests)

	// Total instructions:
	//   4 (arch + x32)
	// + nTraced
	// + 2 (jeq SYS_IOCTL -> +1 else allow; ld arg1)
	// + nBenignIoctl
	// + 1 (jmp trace)
	// + 3 (ret allow, ret trace, ret kill)
	total := 4 + nTraced + 2 + nBenignIoctl + 1 + 3
	allowIdx := uint8(total - 3)
	traceIdx := uint8(total - 2)
	killIdx := uint8(total - 1)

	prog := make([]unix.SockFilter, 0, total)

	// 0: A = seccomp_data.arch
	prog = append(prog, bpfStmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompDataOffsetArch))
	// 1: if arch == AUDIT_ARCH_X86_64 skip kill
	prog = append(prog, bpfJump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.AUDIT_ARCH_X86_64, 0, killIdx-2))

	// 2: A = seccomp_data.nr
	prog = append(prog, bpfStmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompDataOffsetNR))
	// 3: reject x32 ABI (nr >= 0x40000000)
	prog = append(prog, bpfJump(unix.BPF_JMP|unix.BPF_JGE|unix.BPF_K, x32SyscallBit, killIdx-4, 0))

	// 4..4+nTraced-1: trace listed syscalls
	for _, nr := range tracedSyscalls {
		cur := uint8(len(prog))
		prog = append(prog, bpfJump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, nr, traceIdx-cur-1, 0))
	}

	// ioctl filtering: if nr != SYS_IOCTL -> allow
	ioctlCheckIdx := uint8(len(prog))
	prog = append(prog, bpfJump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.SYS_IOCTL, 0, allowIdx-ioctlCheckIdx-1))

	// Load low 32 bits of ioctl request (args[1])
	prog = append(prog, bpfStmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompDataOffsetArg1))
	for _, req := range benignIoctlRequests {
		cur := uint8(len(prog))
		prog = append(prog, bpfJump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, req, allowIdx-cur-1, 0))
	}

	// Non-benign ioctl -> trace
	jmpTraceIdx := uint8(len(prog))
	prog = append(prog, bpfJump(unix.BPF_JMP|unix.BPF_JA, uint32(traceIdx-jmpTraceIdx-1), 0, 0))

	// Terminal return instructions
	prog = append(prog,
		bpfStmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ALLOW),
		bpfStmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_TRACE),
		bpfStmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_KILL_PROCESS),
	)

	return prog
}

// InstallTraceSeccomp sets PR_SET_NO_NEW_PRIVS and installs the seccomp-trace
// BPF filter on the calling process.
func InstallTraceSeccomp() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("seccomp: PR_SET_NO_NEW_PRIVS: %w", err)
	}

	filter := BuildTraceSeccompFilter()
	prog := unix.SockFprog{
		Len:    uint16(len(filter)),
		Filter: &filter[0],
	}

	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0); err != nil {
		return fmt.Errorf("seccomp: PR_SET_SECCOMP: %w", err)
	}
	return nil
}

// BuildBlockSeccompFilter constructs a standalone classic BPF seccomp filter
// that returns ENOSYS for io_uring_* syscalls and EPERM for ptrace, bpf,
// kexec_load, kexec_file_load, and process_vm_readv.
func BuildBlockSeccompFilter() []unix.SockFilter {
	nEnosys := len(enosysBlockedSyscalls)
	nEperm := len(epermBlockedSyscalls)

	// Layout:
	//   [0..1] arch check
	//   [2..3] x32 check
	//   [4..4+nEnosys-1] -> enosys
	//   [4+nEnosys..4+nEnosys+nEperm-1] -> eperm
	//   [allow]
	//   [enosys]
	//   [eperm]
	//   [kill]
	total := 4 + nEnosys + nEperm + 4
	allowIdx := uint8(total - 4)
	enosysIdx := uint8(total - 3)
	epermIdx := uint8(total - 2)
	killIdx := uint8(total - 1)
	_ = allowIdx

	prog := make([]unix.SockFilter, 0, total)
	prog = append(prog, bpfStmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompDataOffsetArch))
	prog = append(prog, bpfJump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.AUDIT_ARCH_X86_64, 0, killIdx-2))
	prog = append(prog, bpfStmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompDataOffsetNR))
	prog = append(prog, bpfJump(unix.BPF_JMP|unix.BPF_JGE|unix.BPF_K, x32SyscallBit, killIdx-4, 0))

	for _, nr := range enosysBlockedSyscalls {
		cur := uint8(len(prog))
		prog = append(prog, bpfJump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, nr, enosysIdx-cur-1, 0))
	}
	for _, nr := range epermBlockedSyscalls {
		cur := uint8(len(prog))
		prog = append(prog, bpfJump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, nr, epermIdx-cur-1, 0))
	}

	prog = append(prog,
		bpfStmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ALLOW),
		bpfStmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS)),
		bpfStmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM)),
		bpfStmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_KILL_PROCESS),
	)
	return prog
}

// InstallBlockSeccomp installs the standalone evasion-blocking seccomp filter.
func InstallBlockSeccomp() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("seccomp: PR_SET_NO_NEW_PRIVS: %w", err)
	}
	filter := BuildBlockSeccompFilter()
	prog := unix.SockFprog{
		Len:    uint16(len(filter)),
		Filter: &filter[0],
	}
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0); err != nil {
		return fmt.Errorf("seccomp: PR_SET_SECCOMP: %w", err)
	}
	return nil
}

func bpfStmt(code uint16, k uint32) unix.SockFilter {
	return unix.SockFilter{Code: code, K: k}
}

func bpfJump(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
	return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}
