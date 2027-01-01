package ebpf

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

func TestDecodeBinaryEvent_AndPtraceParity(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name     string
		ev       RawEvent
		wantType string
		wantCat  interceptor.EventCategory
		wantPath string
		wantAddr string
		wantPort uint16
	}{
		{
			name: "openat",
			ev: RawEvent{
				PID:       1234,
				TID:       1234,
				EventType: EvtOpenat,
				Flags:     0,
				Path:      fixedBytes256("/etc/machine-id"),
				Comm:      fixedBytes16("id_reader"),
			},
			wantType: "openat",
			wantCat:  interceptor.CategoryFilesystem,
			wantPath: "/etc/machine-id",
		},
		{
			name: "openat2",
			ev: RawEvent{
				PID:       1234,
				EventType: EvtOpenat2,
				Path:      fixedBytes256("/home/alice/.ssh/id_rsa"),
			},
			wantType: "openat",
			wantCat:  interceptor.CategoryFilesystem,
			wantPath: "/home/alice/.ssh/id_rsa",
		},
		{
			name: "execve",
			ev: RawEvent{
				PID:       1235,
				EventType: EvtExecve,
				Path:      fixedBytes256("/usr/bin/curl"),
				Args:      fixedBytes256("curl"),
			},
			wantType: "execve",
			wantCat:  interceptor.CategoryProcess,
			wantPath: "/usr/bin/curl",
		},
		{
			name: "connect IPv4",
			ev: RawEvent{
				PID:       1236,
				EventType: EvtConnect,
				Family:    2, // AF_INET
				Port:      443,
				Addr4:     0x22d8b85d, // 93.184.216.34 little-endian
			},
			wantType: "connect",
			wantCat:  interceptor.CategoryNetwork,
			wantAddr: "93.184.216.34",
			wantPort: 443,
		},
		{
			name: "socket",
			ev: RawEvent{
				PID:       1237,
				EventType: EvtSocket,
				Family:    2,
				Flags:     1,
			},
			wantType: "socket",
			wantCat:  interceptor.CategoryNetwork,
		},
		{
			name: "ioctl",
			ev: RawEvent{
				PID:       1238,
				EventType: EvtIoctl,
				Flags:     0x5401,
			},
			wantType: "ioctl",
			wantCat:  interceptor.CategoryUnknown,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := binary.Write(&buf, binary.LittleEndian, tc.ev); err != nil {
				t.Fatalf("binary.Write: %v", err)
			}
			decoded, err := DecodeBinaryEvent(buf.Bytes())
			if err != nil {
				t.Fatalf("DecodeBinaryEvent: %v", err)
			}
			rec, ok := DecodeRawEvent(decoded, t0)
			if !ok {
				t.Fatalf("DecodeRawEvent returned ok=false")
			}
			if rec.Engine != interceptor.EngineEBPF {
				t.Errorf("Engine = %q, want %q", rec.Engine, interceptor.EngineEBPF)
			}
			if rec.Type != tc.wantType {
				t.Errorf("Type = %q, want %q", rec.Type, tc.wantType)
			}
			if rec.Category != tc.wantCat {
				t.Errorf("Category = %q, want %q", rec.Category, tc.wantCat)
			}
			if tc.wantPath != "" && rec.Path != tc.wantPath {
				t.Errorf("Path = %q, want %q", rec.Path, tc.wantPath)
			}
			if tc.wantAddr != "" && rec.Addr != tc.wantAddr {
				t.Errorf("Addr = %q, want %q", rec.Addr, tc.wantAddr)
			}
			if tc.wantPort != 0 && rec.Port != tc.wantPort {
				t.Errorf("Port = %d, want %d", rec.Port, tc.wantPort)
			}
		})
	}
}

func TestParseKernelVersionAndPreflightFallback(t *testing.T) {
	maj, min, err := ParseKernelVersion("7.4.0-6-cachyos")
	if err != nil || maj != 7 || min != 4 {
		t.Fatalf("ParseKernelVersion = (%d, %d, %v), want (7, 4, nil)", maj, min, err)
	}

	if err := CheckRequirements(5, 4, true, true); err == nil {
		t.Error("expected kernel 5.4 to fail minimum 5.8 check")
	}
	if err := CheckRequirements(6, 8, false, true); err == nil {
		t.Error("expected missing BTF to fail")
	}
	if err := CheckRequirements(6, 8, true, false); err == nil {
		t.Error("expected missing CAP_BPF/CAP_PERFMON to fail")
	}
	if err := CheckRequirements(6, 8, true, true); err != nil {
		t.Errorf("expected valid kernel/BTF/caps to pass, got %v", err)
	}
}

func fixedBytes256(s string) [256]byte {
	var out [256]byte
	copy(out[:], s)
	return out
}

func fixedBytes16(s string) [16]byte {
	var out [16]byte
	copy(out[:], s)
	return out
}
