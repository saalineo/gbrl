//go:build linux && amd64

package ptrace

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/memory"
	"github.com/local/gbrl/internal/monitor"
	"golang.org/x/sys/unix"
)

const (
	siocgifconf   = 0x8912
	siocgifaddr   = 0x8915
	siocgifhwaddr = 0x8927

	maxArgvCount  = 64
	maxSockaddrSz = 128
)

// decodeSyscallEntry decodes x86_64 syscall entry registers into a CallRecord.
func decodeSyscallEntry(tid int, regs *unix.PtraceRegs, st *threadState) interceptor.CallRecord {
	rec := interceptor.CallRecord{
		Timestamp: time.Now(),
		Engine:    interceptor.EnginePtrace,
		SyscallNr: regs.Orig_rax,
	}
	if st != nil {
		rec.PID = int32(st.tgid)
		rec.PPID = int32(st.ppid)
		rec.TID = int32(st.tid)
	}

	switch regs.Orig_rax {
	case unix.SYS_OPEN:
		rec.Type = "open"
		if p, err := memory.ReadString(tid, uintptr(regs.Rdi)); err == nil {
			rec.Path = ResolveAtPath(tid, unix.AT_FDCWD, p)
		}
		rec.Flags = regs.Rsi
	case unix.SYS_OPENAT:
		rec.Type = "openat"
		dirfd := int32(regs.Rdi)
		rec.FD = dirfd
		if p, err := memory.ReadString(tid, uintptr(regs.Rsi)); err == nil {
			rec.Path = ResolveAtPath(tid, dirfd, p)
		}
		rec.Flags = regs.Rdx
	case unix.SYS_OPENAT2:
		rec.Type = "openat2"
		decodeOpenat2(tid, regs, &rec)
	case unix.SYS_EXECVE:
		rec.Type = "execve"
		if p, err := memory.ReadString(tid, uintptr(regs.Rdi)); err == nil {
			rec.Path = ResolveAtPath(tid, unix.AT_FDCWD, p)
		}
		rec.Args = readArgv(tid, uintptr(regs.Rsi))
	case unix.SYS_EXECVEAT:
		rec.Type = "execveat"
		dirfd := int32(regs.Rdi)
		rec.FD = dirfd
		if p, err := memory.ReadString(tid, uintptr(regs.Rsi)); err == nil {
			rec.Path = ResolveAtPath(tid, dirfd, p)
		}
		rec.Args = readArgv(tid, uintptr(regs.Rdx))
		rec.Flags = regs.R8
	case unix.SYS_UNLINKAT:
		rec.Type = "unlinkat"
		dirfd := int32(regs.Rdi)
		rec.FD = dirfd
		if p, err := memory.ReadString(tid, uintptr(regs.Rsi)); err == nil {
			rec.Path = ResolveAtPath(tid, dirfd, p)
		}
		rec.Flags = regs.Rdx
	case unix.SYS_RENAMEAT2:
		rec.Type = "renameat2"
		oldDirfd := int32(regs.Rdi)
		rec.FD = oldDirfd
		if p, err := memory.ReadString(tid, uintptr(regs.Rsi)); err == nil {
			rec.Path = ResolveAtPath(tid, oldDirfd, p)
		}
		if dst, err := memory.ReadString(tid, uintptr(regs.R10)); err == nil && dst != "" {
			if rec.Attrs == nil {
				rec.Attrs = make(map[string]string)
			}
			rec.Attrs["dest"] = ResolveAtPath(tid, int32(regs.Rdx), dst)
		}
		rec.Flags = regs.R8
	case unix.SYS_SOCKET:
		rec.Type = "socket"
		decodeSocket(int(regs.Rdi), int(regs.Rsi), int(regs.Rdx), &rec)
	case unix.SYS_CONNECT:
		rec.Type = "connect"
		rec.FD = int32(regs.Rdi)
		readSockaddrInto(tid, uintptr(regs.Rsi), int(regs.Rdx), &rec)
	case unix.SYS_SENDTO:
		rec.Type = "sendto"
		rec.FD = int32(regs.Rdi)
		rec.DataSize = int(regs.Rdx)
		rec.Flags = regs.R10
		readSockaddrInto(tid, uintptr(regs.R8), int(regs.R9), &rec)
	case unix.SYS_SENDMSG:
		rec.Type = "sendmsg"
		rec.FD = int32(regs.Rdi)
		rec.Flags = regs.Rdx
		decodeSendmsg(tid, uintptr(regs.Rsi), &rec)
	case unix.SYS_SENDMMSG:
		rec.Type = "sendmmsg"
		rec.FD = int32(regs.Rdi)
		rec.Flags = regs.R10
		// struct mmsghdr embeds struct msghdr as its first member at offset 0.
		decodeSendmsg(tid, uintptr(regs.Rsi), &rec)
	case unix.SYS_IOCTL:
		rec.Type = "ioctl"
		decodeIoctl(int32(regs.Rdi), regs.Rsi, &rec)
	case unix.SYS_IO_URING_SETUP:
		rec.Type = "io_uring_setup"
	case unix.SYS_IO_URING_ENTER:
		rec.Type = "io_uring_enter"
	case unix.SYS_IO_URING_REGISTER:
		rec.Type = "io_uring_register"
	case unix.SYS_PTRACE:
		rec.Type = "ptrace"
	case unix.SYS_BPF:
		rec.Type = "bpf"
	case unix.SYS_KEXEC_LOAD:
		rec.Type = "kexec_load"
	case unix.SYS_KEXEC_FILE_LOAD:
		rec.Type = "kexec_file_load"
	case unix.SYS_PROCESS_VM_READV:
		rec.Type = "process_vm_readv"
		if rec.Attrs == nil {
			rec.Attrs = make(map[string]string)
		}
		rec.Attrs["target_pid"] = fmt.Sprintf("%d", int32(regs.Rdi))
	default:
		rec.Type = fmt.Sprintf("sys_%d", regs.Orig_rax)
	}

	return rec.Normalize()
}

// decodeSocket extracts socket domain, type, and protocol metadata.
func decodeSocket(domain, sockType, protocol int, rec *interceptor.CallRecord) {
	if rec.Attrs == nil {
		rec.Attrs = make(map[string]string)
	}
	domName := socketDomainName(domain)
	protoName := socketProtocolName(domain, protocol)

	rec.Attrs["domain"] = domName
	rec.Attrs["sock_type"] = fmt.Sprintf("0x%x", sockType)
	if protoName != "" {
		rec.Attrs["protocol"] = protoName
	}

	if domain == unix.AF_NETLINK && protoName != "" {
		rec.Addr = domName + ":" + protoName
	} else {
		rec.Addr = domName
	}
}

func socketDomainName(domain int) string {
	switch domain {
	case unix.AF_INET:
		return "AF_INET"
	case unix.AF_INET6:
		return "AF_INET6"
	case unix.AF_UNIX:
		return "AF_UNIX"
	case unix.AF_NETLINK:
		return "AF_NETLINK"
	default:
		return fmt.Sprintf("AF_%d", domain)
	}
}

func socketProtocolName(domain, protocol int) string {
	if domain == unix.AF_NETLINK {
		switch protocol {
		case unix.NETLINK_ROUTE:
			return "NETLINK_ROUTE"
		case unix.NETLINK_SOCK_DIAG:
			return "NETLINK_SOCK_DIAG"
		default:
			return fmt.Sprintf("NETLINK_%d", protocol)
		}
	}
	if protocol == 0 {
		return ""
	}
	return fmt.Sprintf("%d", protocol)
}

// decodeIoctl records ioctl requests and flags interface/hardware enumeration ioctls.
func decodeIoctl(fd int32, req uint64, rec *interceptor.CallRecord) {
	rec.FD = fd
	rec.Flags = req
	if rec.Attrs == nil {
		rec.Attrs = make(map[string]string)
	}

	// Mask to 32-bit request code to handle sign-extended values uniformly.
	code := uint32(req)
	switch code {
	case siocgifhwaddr:
		rec.Attrs["ioctl_op"] = "SIOCGIFHWADDR"
		rec.Attrs["flagged"] = "true"
		rec.ResourceClass = "mac"
	case siocgifconf:
		rec.Attrs["ioctl_op"] = "SIOCGIFCONF"
		rec.Attrs["flagged"] = "true"
		rec.ResourceClass = "network_if"
	case siocgifaddr:
		rec.Attrs["ioctl_op"] = "SIOCGIFADDR"
		rec.Attrs["flagged"] = "true"
		rec.ResourceClass = "network_if"
	default:
		rec.Attrs["ioctl_op"] = fmt.Sprintf("0x%x", code)
	}
}

// decodeSendmsg reads struct msghdr.msg_name from tracee memory and parses the sockaddr.
func decodeSendmsg(tid int, msgPtr uintptr, rec *interceptor.CallRecord) {
	if msgPtr == 0 {
		return
	}
	// On x86_64: msg_name (8 bytes at 0), msg_namelen (4 bytes at 8).
	hdr, err := memory.ReadBytes(tid, msgPtr, 12)
	if err != nil || len(hdr) < 12 {
		return
	}
	namePtr := uintptr(binary.LittleEndian.Uint64(hdr[0:8]))
	nameLen := int(binary.LittleEndian.Uint32(hdr[8:12]))
	readSockaddrInto(tid, namePtr, nameLen, rec)
}

func readSockaddrInto(tid int, addrPtr uintptr, addrLen int, rec *interceptor.CallRecord) {
	if addrPtr == 0 || addrLen <= 0 {
		return
	}
	if addrLen > maxSockaddrSz {
		addrLen = maxSockaddrSz
	}
	raw, err := memory.ReadBytes(tid, addrPtr, addrLen)
	if err != nil || len(raw) < 2 {
		return
	}
	rec.Addr, rec.Port = monitor.ParseSockaddr(raw)
}

func readArgv(tid int, argvPtr uintptr) []string {
	if argvPtr == 0 {
		return nil
	}
	var args []string
	for i := 0; i < maxArgvCount; i++ {
		ptrBytes, err := memory.ReadBytes(tid, argvPtr+uintptr(i*8), 8)
		if err != nil || len(ptrBytes) < 8 {
			break
		}
		argAddr := uintptr(binary.LittleEndian.Uint64(ptrBytes))
		if argAddr == 0 {
			break
		}
		s, err := memory.ReadString(tid, argAddr)
		if err != nil {
			break
		}
		args = append(args, s)
	}
	return args
}
