// Package ebpf implements a Linux eBPF (tracepoints + LSM + cgroup v2)
// capture.Backend and cross-platform binary ring-buffer event decoding.
package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

// Event type IDs matching enum gbrl_event_type in bpf/watch.c.
const (
	EvtOpenat  uint32 = 1
	EvtOpenat2 uint32 = 2
	EvtExecve  uint32 = 3
	EvtConnect uint32 = 4
	EvtSocket  uint32 = 5
	EvtIoctl   uint32 = 6
)

const (
	pathMax = 256
	argsMax = 256
	// RawEventSize is the exact byte size of struct gbrl_event in bpf/watch.c.
	RawEventSize = 8 + 8 + 4 + 4 + 4 + 4 + 8 + 2 + 2 + 4 + 16 + 4 + 16 + pathMax + argsMax
)

// RawEvent mirrors struct gbrl_event from bpf/watch.c.
type RawEvent struct {
	TimestampNS uint64
	CgroupID    uint64
	PID         uint32
	TID         uint32
	PPID        uint32
	EventType   uint32
	Flags       uint64
	Port        uint16
	Family      uint16
	Addr4       uint32
	Addr6       [16]byte
	Decision    int32
	Comm        [16]byte
	Path        [pathMax]byte
	Args        [argsMax]byte
}

// DecodeBinaryEvent parses a raw ring-buffer record into RawEvent.
func DecodeBinaryEvent(data []byte) (RawEvent, error) {
	if len(data) < RawEventSize {
		return RawEvent{}, fmt.Errorf("ebpf: short ringbuf record (%d < %d)", len(data), RawEventSize)
	}
	var ev RawEvent
	if err := binary.Read(bytes.NewReader(data[:RawEventSize]), binary.LittleEndian, &ev); err != nil {
		return RawEvent{}, fmt.Errorf("ebpf: decode event: %w", err)
	}
	return ev, nil
}

// DecodeRawEvent converts a RawEvent into a normalized CallRecord with EngineEBPF,
// matching ptrace CallRecord semantics for cross-backend rule parity.
func DecodeRawEvent(ev RawEvent, ts time.Time) (interceptor.CallRecord, bool) {
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	comm := cString(ev.Comm[:])
	path := cString(ev.Path[:])
	arg0 := cString(ev.Args[:])

	rec := interceptor.CallRecord{
		Timestamp: ts,
		Engine:    interceptor.EngineEBPF,
		PID:       int32(ev.PID),
		PPID:      int32(ev.PPID),
		TID:       int32(ev.TID),
		Comm:      comm,
		Flags:     ev.Flags,
	}
	if ev.Decision != 0 {
		rec.Decision = interceptor.DecisionDeny
	}

	switch ev.EventType {
	case EvtOpenat, EvtOpenat2:
		rec.Type = "openat"
		rec.Category = interceptor.CategoryFilesystem
		rec.Path = path
		return rec, true

	case EvtExecve:
		rec.Type = "execve"
		rec.Category = interceptor.CategoryProcess
		rec.Path = path
		rec.Exe = path
		if arg0 != "" {
			rec.Args = []string{arg0}
		}
		return rec, true

	case EvtConnect:
		rec.Type = "connect"
		rec.Category = interceptor.CategoryNetwork
		rec.Port = ev.Port
		switch ev.Family {
		case 2: // AF_INET
			ip := make(net.IP, 4)
			binary.LittleEndian.PutUint32(ip, ev.Addr4)
			rec.Addr = ip.String()
		case 10: // AF_INET6
			rec.Addr = net.IP(ev.Addr6[:]).String()
		}
		return rec, true

	case EvtSocket:
		rec.Type = "socket"
		rec.Category = interceptor.CategoryNetwork
		return rec, true

	case EvtIoctl:
		rec.Type = "ioctl"
		rec.Category = interceptor.CategoryUnknown
		return rec, true

	default:
		return interceptor.CallRecord{}, false
	}
}

// ParseKernelVersion extracts (major, minor) from a uname release string (e.g. "6.8.1-arch1").
func ParseKernelVersion(release string) (int, int, error) {
	parts := strings.SplitN(strings.TrimSpace(release), ".", 3)
	if len(parts) < 2 {
		return 0, 0, fmt.Errorf("ebpf: invalid kernel release %q", release)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, fmt.Errorf("ebpf: invalid kernel major %q: %w", parts[0], err)
	}
	minorStr := parts[1]
	for i, r := range minorStr {
		if r < '0' || r > '9' {
			minorStr = minorStr[:i]
			break
		}
	}
	minor, err := strconv.Atoi(minorStr)
	if err != nil {
		return 0, 0, fmt.Errorf("ebpf: invalid kernel minor %q: %w", parts[1], err)
	}
	return major, minor, nil
}

// CheckRequirements validates kernel >= 5.8, BTF availability, and BPF capabilities.
func CheckRequirements(major, minor int, hasBTF, hasCaps bool) error {
	if major < 5 || (major == 5 && minor < 8) {
		return fmt.Errorf("ebpf: kernel %d.%d < 5.8 (ringbuf/LSM requires >= 5.8); falling back to ptrace", major, minor)
	}
	if !hasBTF {
		return fmt.Errorf("ebpf: /sys/kernel/btf/vmlinux missing (BTF required); falling back to ptrace")
	}
	if !hasCaps {
		return fmt.Errorf("ebpf: CAP_BPF/CAP_PERFMON or root required; falling back to ptrace")
	}
	return nil
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return string(b)
}
