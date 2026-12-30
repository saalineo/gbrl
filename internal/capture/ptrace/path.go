//go:build linux && amd64

package ptrace

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/memory"
	"golang.org/x/sys/unix"
)

const openHowMinSize = 24

// ResolveAtPath resolves rawPath relative to dirfd (or cwd when dirfd == AT_FDCWD)
// inside the tracee's mount namespace via /proc/<tid>/{cwd,fd/<dirfd>}.
func ResolveAtPath(tid int, dirfd int32, rawPath string) string {
	return resolveAtPath("/proc", tid, dirfd, rawPath)
}

func resolveAtPath(procRoot string, tid int, dirfd int32, rawPath string) string {
	if rawPath == "" {
		return ""
	}
	if filepath.IsAbs(rawPath) {
		return filepath.Clean(rawPath)
	}

	var linkPath string
	switch {
	case dirfd == unix.AT_FDCWD:
		linkPath = filepath.Join(procRoot, strconv.Itoa(tid), "cwd")
	case dirfd >= 0:
		linkPath = filepath.Join(procRoot, strconv.Itoa(tid), "fd", strconv.Itoa(int(dirfd)))
	default:
		return filepath.Clean(rawPath)
	}

	base, err := os.Readlink(linkPath)
	if err != nil {
		return filepath.Clean(rawPath)
	}
	return filepath.Clean(filepath.Join(base, rawPath))
}

// decodeOpenat2 decodes SYS_OPENAT2(dirfd=Rdi, pathname=Rsi, how=Rdx, size=R10).
func decodeOpenat2(tid int, regs *unix.PtraceRegs, rec *interceptor.CallRecord) {
	dirfd := int32(regs.Rdi)
	rawPath, err := memory.ReadString(tid, uintptr(regs.Rsi))
	if err == nil && rawPath != "" {
		rec.Path = ResolveAtPath(tid, dirfd, rawPath)
	}
	rec.FD = dirfd

	howSize := int(regs.R10)
	if howSize <= 0 || howSize > 64 {
		howSize = openHowMinSize
	}
	if regs.Rdx == 0 || howSize < 8 {
		return
	}
	buf, err := memory.ReadBytes(tid, uintptr(regs.Rdx), howSize)
	if err != nil || len(buf) < 8 {
		return
	}
	rec.Flags = binary.LittleEndian.Uint64(buf[0:8])
	if len(buf) >= 24 {
		if resolve := binary.LittleEndian.Uint64(buf[16:24]); resolve != 0 {
			if rec.Attrs == nil {
				rec.Attrs = make(map[string]string)
			}
			rec.Attrs["resolve"] = fmt.Sprintf("0x%x", resolve)
		}
	}
}
