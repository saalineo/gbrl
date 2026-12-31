//go:build linux

package linux

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Landlock filesystem access flags (ABI v1-v4).
const (
	landlockAccessFSExecute    uint64 = 1 << 0
	landlockAccessFSWriteFile  uint64 = 1 << 1
	landlockAccessFSReadFile   uint64 = 1 << 2
	landlockAccessFSReadDir    uint64 = 1 << 3
	landlockAccessFSRemoveDir  uint64 = 1 << 4
	landlockAccessFSRemoveFile uint64 = 1 << 5
	landlockAccessFSMakeChar   uint64 = 1 << 6
	landlockAccessFSMakeDir    uint64 = 1 << 7
	landlockAccessFSMakeReg    uint64 = 1 << 8
	landlockAccessFSMakeSock   uint64 = 1 << 9
	landlockAccessFSMakeFIFO   uint64 = 1 << 10
	landlockAccessFSMakeBlock  uint64 = 1 << 11
	landlockAccessFSMakeSym    uint64 = 1 << 12
	landlockAccessFSRefer      uint64 = 1 << 13 // ABI v2
	landlockAccessFSTruncate   uint64 = 1 << 14 // ABI v3

	landlockRulePathBeneath = 1
)

type landlockRulesetAttr struct {
	HandledAccessFS  uint64
	HandledAccessNet uint64 // ABI v4+; ignored by v1-v3 when size=8
}

type landlockPathBeneathAttr struct {
	AllowedAccess uint64
	ParentFd      int32
	_pad          uint32
}

// LandlockConfig specifies the filesystem paths to permit under Landlock.
type LandlockConfig struct {
	Workspace string
	HomeDir   string
	ROPaths   []string
	RWPaths   []string
	Enforce   bool
}

// DetectLandlockABI queries the kernel's supported Landlock ABI version.
// Returns 0 and an error if Landlock is unavailable.
func DetectLandlockABI() (int, error) {
	abi, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		0,
		0,
		uintptr(landlockCreateRulesetVersion),
	)
	if errno != 0 {
		return 0, errno
	}
	return int(abi), nil
}

// landlockHandledAccessFS returns the supported handled_access_fs bitmask and
// ruleset attr struct size for the given Landlock ABI version (v1-v4+).
func landlockHandledAccessFS(abi int) (handled uint64, readOnly uint64, readWrite uint64, attrSize uintptr) {
	readOnly = landlockAccessFSExecute | landlockAccessFSReadFile | landlockAccessFSReadDir
	writeBase := landlockAccessFSWriteFile |
		landlockAccessFSRemoveDir |
		landlockAccessFSRemoveFile |
		landlockAccessFSMakeChar |
		landlockAccessFSMakeDir |
		landlockAccessFSMakeReg |
		landlockAccessFSMakeSock |
		landlockAccessFSMakeFIFO |
		landlockAccessFSMakeBlock |
		landlockAccessFSMakeSym

	if abi >= 2 {
		writeBase |= landlockAccessFSRefer
	}
	if abi >= 3 {
		writeBase |= landlockAccessFSTruncate
	}

	readWrite = readOnly | writeBase
	handled = readWrite

	// ABI v1-v3 use an 8-byte ruleset_attr (handled_access_fs only).
	// ABI v4+ added handled_access_net (16 bytes total).
	attrSize = 8
	if abi >= 4 {
		attrSize = 16
	}
	return handled, readOnly, readWrite, attrSize
}

// ApplyLandlock creates and enforces a Landlock filesystem ruleset on the
// calling process. When cfg.Enforce is true, any failure returns an error
// (fail-closed).
func ApplyLandlock(cfg LandlockConfig) error {
	abi, err := DetectLandlockABI()
	if err != nil {
		if cfg.Enforce {
			return fmt.Errorf("landlock: unavailable in enforce mode: %w", err)
		}
		return nil
	}
	if abi < 1 {
		if cfg.Enforce {
			return errors.New("landlock: kernel reported ABI < 1 in enforce mode")
		}
		return nil
	}

	handled, roAccess, rwAccess, attrSize := landlockHandledAccessFS(abi)
	attr := landlockRulesetAttr{
		HandledAccessFS: handled,
	}

	rulesetFd, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		attrSize,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("landlock: create ruleset (abi v%d): %w", abi, errno)
	}
	fd := int(rulesetFd)
	defer unix.Close(fd)

	// Default RO system paths.
	roPaths := []string{"/usr", "/lib", "/lib64", "/bin", "/etc"}
	roPaths = append(roPaths, cfg.ROPaths...)
	for _, p := range roPaths {
		if err := addLandlockPathRule(fd, p, roAccess); err != nil {
			return fmt.Errorf("landlock: add RO rule %q: %w", p, err)
		}
	}

	// Default RW paths: $WORKSPACE, /tmp, $S/home.
	rwPaths := []string{"/tmp"}
	if cfg.Workspace != "" {
		rwPaths = append(rwPaths, cfg.Workspace)
	}
	if cfg.HomeDir != "" {
		rwPaths = append(rwPaths, cfg.HomeDir)
	}
	rwPaths = append(rwPaths, cfg.RWPaths...)
	for _, p := range rwPaths {
		if err := addLandlockPathRule(fd, p, rwAccess); err != nil {
			return fmt.Errorf("landlock: add RW rule %q: %w", p, err)
		}
	}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("landlock: PR_SET_NO_NEW_PRIVS: %w", err)
	}

	_, _, errno = unix.Syscall(
		unix.SYS_LANDLOCK_RESTRICT_SELF,
		uintptr(fd),
		0,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("landlock: restrict self: %w", errno)
	}
	return nil
}

func addLandlockPathRule(rulesetFd int, path string, access uint64) error {
	if path == "" {
		return nil
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		resolved = path
	}

	info, err := os.Stat(resolved)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	// Landlock file rules cannot hold directory-only access flags (READ_DIR,
	// REMOVE_DIR, MAKE_*, REFER). Strip them for regular files.
	allowed := access
	if !info.IsDir() {
		allowed &= landlockAccessFSExecute | landlockAccessFSWriteFile | landlockAccessFSReadFile | landlockAccessFSTruncate
	}

	pathFd, err := unix.Open(resolved, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer unix.Close(pathFd)

	rule := landlockPathBeneathAttr{
		AllowedAccess: allowed,
		ParentFd:      int32(pathFd),
	}
	_, _, errno := unix.Syscall6(
		unix.SYS_LANDLOCK_ADD_RULE,
		uintptr(rulesetFd),
		uintptr(landlockRulePathBeneath),
		uintptr(unsafe.Pointer(&rule)),
		0,
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}
