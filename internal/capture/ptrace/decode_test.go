//go:build linux && amd64

package ptrace

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"github.com/local/gbrl/internal/interceptor"
	"golang.org/x/sys/unix"
)

func TestResolveAtPath_RelativeAndDirfd(t *testing.T) {
	procRoot := t.TempDir()
	tid := 4242
	fdDir := filepath.Join(procRoot, "4242", "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/workspace/app", filepath.Join(procRoot, "4242", "cwd")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/ssl", filepath.Join(fdDir, "7")); err != nil {
		t.Fatal(err)
	}

	if got := resolveAtPath(procRoot, tid, unix.AT_FDCWD, "configs/app.yaml"); got != "/workspace/app/configs/app.yaml" {
		t.Fatalf("AT_FDCWD relative = %q, want /workspace/app/configs/app.yaml", got)
	}
	if got := resolveAtPath(procRoot, tid, 7, "../hosts"); got != "/etc/hosts" {
		t.Fatalf("dirfd=7 relative = %q, want /etc/hosts", got)
	}
	if got := resolveAtPath(procRoot, tid, 7, "/var/log/syslog"); got != "/var/log/syslog" {
		t.Fatalf("absolute path = %q, want /var/log/syslog", got)
	}

	// Verify real /proc/self/cwd resolution against current process.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if got := ResolveAtPath(os.Getpid(), unix.AT_FDCWD, "tracer.go"); got != filepath.Join(cwd, "tracer.go") {
		t.Fatalf("ResolveAtPath(self, AT_FDCWD) = %q, want %q", got, filepath.Join(cwd, "tracer.go"))
	}
}

func TestDecodeSocket_NetlinkAndInet(t *testing.T) {
	var nlRec interceptor.CallRecord
	decodeSocket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE, &nlRec)
	if nlRec.Addr != "AF_NETLINK:NETLINK_ROUTE" {
		t.Fatalf("netlink Addr = %q, want AF_NETLINK:NETLINK_ROUTE", nlRec.Addr)
	}
	if nlRec.Attrs["domain"] != "AF_NETLINK" || nlRec.Attrs["protocol"] != "NETLINK_ROUTE" {
		t.Fatalf("netlink Attrs = %+v", nlRec.Attrs)
	}

	var diagRec interceptor.CallRecord
	decodeSocket(unix.AF_NETLINK, unix.SOCK_DGRAM, unix.NETLINK_SOCK_DIAG, &diagRec)
	if diagRec.Addr != "AF_NETLINK:NETLINK_SOCK_DIAG" {
		t.Fatalf("sock_diag Addr = %q, want AF_NETLINK:NETLINK_SOCK_DIAG", diagRec.Addr)
	}

	var inetRec interceptor.CallRecord
	decodeSocket(unix.AF_INET6, unix.SOCK_STREAM, 0, &inetRec)
	if inetRec.Addr != "AF_INET6" {
		t.Fatalf("inet6 Addr = %q, want AF_INET6", inetRec.Addr)
	}
}

func TestDecodeIoctl_HardwareAndNetworkFlags(t *testing.T) {
	tests := []struct {
		req     uint64
		wantOp  string
		wantCls string
		flagged bool
	}{
		{req: siocgifhwaddr, wantOp: "SIOCGIFHWADDR", wantCls: "mac", flagged: true},
		{req: siocgifconf, wantOp: "SIOCGIFCONF", wantCls: "network_if", flagged: true},
		{req: siocgifaddr, wantOp: "SIOCGIFADDR", wantCls: "network_if", flagged: true},
		{req: 0x5401, wantOp: "0x5401", wantCls: "", flagged: false},
	}

	for _, tc := range tests {
		var rec interceptor.CallRecord
		decodeIoctl(3, tc.req, &rec)
		if rec.Attrs["ioctl_op"] != tc.wantOp {
			t.Fatalf("req=%#x ioctl_op=%q, want %q", tc.req, rec.Attrs["ioctl_op"], tc.wantOp)
		}
		if rec.ResourceClass != tc.wantCls {
			t.Fatalf("req=%#x ResourceClass=%q, want %q", tc.req, rec.ResourceClass, tc.wantCls)
		}
		if (rec.Attrs["flagged"] == "true") != tc.flagged {
			t.Fatalf("req=%#x flagged=%q, want %v", tc.req, rec.Attrs["flagged"], tc.flagged)
		}
	}
}

func TestDecodeSendmsg_And_Openat2(t *testing.T) {
	// Build a sockaddr_in for 127.0.0.1:4444 in current process memory.
	sa := make([]byte, 16)
	binary.LittleEndian.PutUint16(sa[0:2], unix.AF_INET)
	binary.BigEndian.PutUint16(sa[2:4], 4444)
	copy(sa[4:8], []byte{127, 0, 0, 1})

	// x86_64 struct msghdr prefix: msg_name (8B) + msg_namelen (4B)
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint64(hdr[0:8], uint64(uintptr(unsafe.Pointer(&sa[0]))))
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(sa)))

	var msgRec interceptor.CallRecord
	decodeSendmsg(os.Getpid(), uintptr(unsafe.Pointer(&hdr[0])), &msgRec)
	if msgRec.Addr != "127.0.0.1" || msgRec.Port != 4444 {
		t.Fatalf("decodeSendmsg = (%q, %d), want (127.0.0.1, 4444)", msgRec.Addr, msgRec.Port)
	}

	// Test openat2 open_how decoding.
	pathBytes := append([]byte("/etc/hosts"), 0)
	openHow := make([]byte, 24)
	binary.LittleEndian.PutUint64(openHow[0:8], uint64(unix.O_RDONLY))
	binary.LittleEndian.PutUint64(openHow[16:24], 0x10) // RESOLVE_BENEATH

	regs := unix.PtraceRegs{
		Rdi: ^uint64(99), // int32(-100) = AT_FDCWD
		Rsi: uint64(uintptr(unsafe.Pointer(&pathBytes[0]))),
		Rdx: uint64(uintptr(unsafe.Pointer(&openHow[0]))),
		R10: 24,
	}
	var openRec interceptor.CallRecord
	decodeOpenat2(os.Getpid(), &regs, &openRec)
	if openRec.Path != "/etc/hosts" || openRec.Flags != uint64(unix.O_RDONLY) || openRec.Attrs["resolve"] != "0x10" {
		t.Fatalf("decodeOpenat2 = %+v", openRec)
	}

	runtime.KeepAlive(sa)
	runtime.KeepAlive(hdr)
	runtime.KeepAlive(pathBytes)
	runtime.KeepAlive(openHow)
}
