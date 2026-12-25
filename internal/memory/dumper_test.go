package memory

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestDumpBuffer(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "wasm_mem.bin")

	payload := []byte("secret-payload-data")
	if err := DumpBuffer(1234, 0x1000, "rw-", payload, outPath); err != nil {
		t.Fatalf("DumpBuffer: %v", err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read dump: %v", err)
	}
	if len(raw) < 28 {
		t.Fatalf("dump too short: %d bytes", len(raw))
	}
	if string(raw[0:4]) != magic {
		t.Fatalf("magic = %q, want %q", string(raw[0:4]), magic)
	}
	if ver := binary.LittleEndian.Uint32(raw[4:8]); ver != version {
		t.Fatalf("version = %d, want %d", ver, version)
	}
	if pid := binary.LittleEndian.Uint64(raw[16:24]); pid != 1234 {
		t.Fatalf("pid = %d, want 1234", pid)
	}
	if numRegions := binary.LittleEndian.Uint32(raw[24:28]); numRegions != 1 {
		t.Fatalf("numRegions = %d, want 1", numRegions)
	}
	if !bytes.Contains(raw[28:], payload) {
		t.Fatalf("expected payload in dump")
	}
}

func TestDumpBufferEmpty(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "empty_mem.bin")

	if err := DumpBuffer(7, 0, "rw-", nil, outPath); err != nil {
		t.Fatalf("DumpBuffer(nil): %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read dump: %v", err)
	}
	if len(raw) != 28 {
		t.Fatalf("len = %d, want 28", len(raw))
	}
	if numRegions := binary.LittleEndian.Uint32(raw[24:28]); numRegions != 0 {
		t.Fatalf("numRegions = %d, want 0", numRegions)
	}
}

func TestDumpSelfHeaderValid(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "self_mem.bin")

	if err := Dump(os.Getpid(), outPath); err != nil {
		t.Fatalf("Dump(self): %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read dump: %v", err)
	}
	if len(raw) < 28 {
		t.Fatalf("dump too short: %d", len(raw))
	}
	if string(raw[0:4]) != magic {
		t.Fatalf("magic = %q, want %q", string(raw[0:4]), magic)
	}
	if pid := binary.LittleEndian.Uint64(raw[16:24]); pid != uint64(os.Getpid()) {
		t.Fatalf("pid = %d, want %d", pid, os.Getpid())
	}
	if numRegions := binary.LittleEndian.Uint32(raw[24:28]); numRegions == 0 {
		t.Fatalf("expected numRegions > 0 for self process dump")
	}
}
