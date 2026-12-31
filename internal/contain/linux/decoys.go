//go:build linux

package linux

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	defaultSandboxHome = "/home/agent"
	defaultSandboxUser = "agent"
	defaultSandboxUID  = 1000
	defaultSandboxGID  = 1000
)

// DecoyIdentity holds deterministic per-profile fake host identifiers.
type DecoyIdentity struct {
	Profile   string `json:"profile"`
	Seed      string `json:"seed"`
	MachineID string `json:"machine_id"`
	BootID    string `json:"boot_id"`
	Hostname  string `json:"hostname"`
	Username  string `json:"username"`
	UID       int    `json:"uid"`
	GID       int    `json:"gid"`
}

// SandboxLayout describes the prepared temporary filesystem directories for a
// sandboxed session ($S/etc, $S/home, and decoy identity).
type SandboxLayout struct {
	RootDir  string
	EtcDir   string
	HomeDir  string
	Identity DecoyIdentity
	// HostAlternatives is true when /etc/alternatives exists on the host.
	HostAlternatives bool
}

// Cleanup removes the temporary sandbox root directory.
func (l *SandboxLayout) Cleanup() error {
	if l == nil || l.RootDir == "" {
		return nil
	}
	return os.RemoveAll(l.RootDir)
}

// LoadOrCreateDecoyIdentity loads the persisted decoy identity for profile from
// <baseDir>/profiles/<profile>/decoys.json, or generates and persists a new
// deterministic identity if none exists. If baseDir is empty, ~/.gbrl is used.
func LoadOrCreateDecoyIdentity(profile, baseDir string) (DecoyIdentity, error) {
	if profile == "" {
		profile = "balanced"
	}
	if baseDir == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			home = os.TempDir()
		}
		baseDir = filepath.Join(home, ".gbrl")
	}

	safeProfile := sanitizeProfileName(profile)
	decoyPath := filepath.Join(baseDir, "profiles", safeProfile, "decoys.json")

	if data, err := os.ReadFile(decoyPath); err == nil {
		var id DecoyIdentity
		if jsonErr := json.Unmarshal(data, &id); jsonErr == nil &&
			len(id.MachineID) == 32 && id.BootID != "" && id.Hostname != "" {
			return id, nil
		}
	}

	seedBytes := make([]byte, 32)
	if _, err := rand.Read(seedBytes); err != nil {
		return DecoyIdentity{}, fmt.Errorf("decoys: generate seed: %w", err)
	}
	seedHex := hex.EncodeToString(seedBytes)

	id := deriveDecoyIdentity(safeProfile, seedHex)

	// Guarantee uniqueness from real host machine-id and boot_id.
	hostMachineID := readTrimmed("/etc/machine-id")
	hostBootID := readTrimmed("/proc/sys/kernel/random/boot_id")
	for (hostMachineID != "" && id.MachineID == hostMachineID) ||
		(hostBootID != "" && id.BootID == hostBootID) {
		if _, err := rand.Read(seedBytes); err != nil {
			return DecoyIdentity{}, fmt.Errorf("decoys: regenerate seed: %w", err)
		}
		id = deriveDecoyIdentity(safeProfile, hex.EncodeToString(seedBytes))
	}

	if err := os.MkdirAll(filepath.Dir(decoyPath), 0o700); err != nil {
		return DecoyIdentity{}, fmt.Errorf("decoys: mkdir %q: %w", filepath.Dir(decoyPath), err)
	}
	encoded, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return DecoyIdentity{}, fmt.Errorf("decoys: marshal: %w", err)
	}
	if err := os.WriteFile(decoyPath, encoded, 0o600); err != nil {
		return DecoyIdentity{}, fmt.Errorf("decoys: write %q: %w", decoyPath, err)
	}
	return id, nil
}

// deriveDecoyIdentity deterministically computes a 32-char hex machine-id,
// RFC 4122 v4-formatted UUID boot_id, and decoy hostname from profile + seed.
func deriveDecoyIdentity(profile, seedHex string) DecoyIdentity {
	machSum := sha256.Sum256([]byte("gbrl:machine-id:" + profile + ":" + seedHex))
	machineID := hex.EncodeToString(machSum[:16]) // 32-char lowercase hex

	bootSum := sha256.Sum256([]byte("gbrl:boot-id:" + profile + ":" + seedHex))
	bootBytes := bootSum[:16]
	bootBytes[6] = (bootBytes[6] & 0x0f) | 0x40 // version 4
	bootBytes[8] = (bootBytes[8] & 0x3f) | 0x80 // variant 10
	bootID := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		bootBytes[0:4], bootBytes[4:6], bootBytes[6:8], bootBytes[8:10], bootBytes[10:16])

	hostSum := sha256.Sum256([]byte("gbrl:hostname:" + profile + ":" + seedHex))
	hostname := fmt.Sprintf("gbrl-%s", hex.EncodeToString(hostSum[:4]))

	return DecoyIdentity{
		Profile:   profile,
		Seed:      seedHex,
		MachineID: machineID,
		BootID:    bootID,
		Hostname:  hostname,
		Username:  defaultSandboxUser,
		UID:       defaultSandboxUID,
		GID:       defaultSandboxGID,
	}
}

// PrepareSandboxLayout creates a temporary sandbox root containing minimal
// $S/etc (with decoy machine-id, hostname, passwd, group, plus ld.so.cache,
// nsswitch.conf, localtime, and /etc/alternatives mountpoint) and isolated $S/home.
func PrepareSandboxLayout(profile, baseDir string, seedFiles map[string][]byte) (*SandboxLayout, error) {
	id, err := LoadOrCreateDecoyIdentity(profile, baseDir)
	if err != nil {
		return nil, err
	}

	rootDir, err := os.MkdirTemp("", "gbrl-sandbox-*")
	if err != nil {
		return nil, fmt.Errorf("decoys: mkdtemp: %w", err)
	}

	etcDir := filepath.Join(rootDir, "etc")
	homeDir := filepath.Join(rootDir, "home")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		_ = os.RemoveAll(rootDir)
		return nil, fmt.Errorf("decoys: mkdir etc: %w", err)
	}
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		_ = os.RemoveAll(rootDir)
		return nil, fmt.Errorf("decoys: mkdir home: %w", err)
	}

	if err := populateSandboxEtc(etcDir, id); err != nil {
		_ = os.RemoveAll(rootDir)
		return nil, err
	}
	if err := populateSandboxHome(homeDir, seedFiles); err != nil {
		_ = os.RemoveAll(rootDir)
		return nil, err
	}

	var hasAlternatives bool
	if info, statErr := os.Stat("/etc/alternatives"); statErr == nil && info.IsDir() {
		if mkErr := os.MkdirAll(filepath.Join(etcDir, "alternatives"), 0o755); mkErr == nil {
			hasAlternatives = true
		}
	}

	return &SandboxLayout{
		RootDir:          rootDir,
		EtcDir:           etcDir,
		HomeDir:          homeDir,
		Identity:         id,
		HostAlternatives: hasAlternatives,
	}, nil
}

func populateSandboxEtc(etcDir string, id DecoyIdentity) error {
	passwdContent := fmt.Sprintf("root:x:0:0:root:/root:/bin/sh\n%s:x:%d:%d:%s:%s:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
		id.Username, id.UID, id.GID, id.Username, defaultSandboxHome)
	groupContent := fmt.Sprintf("root:x:0:\n%s:x:%d:\nnogroup:x:65534:\n",
		id.Username, id.GID)

	decoys := map[string]string{
		"machine-id": id.MachineID + "\n",
		"hostname":   id.Hostname + "\n",
		"passwd":     passwdContent,
		"group":      groupContent,
		"hosts":      fmt.Sprintf("127.0.0.1 localhost %s\n::1 localhost\n", id.Hostname),
	}
	for name, content := range decoys {
		if err := os.WriteFile(filepath.Join(etcDir, name), []byte(content), 0o644); err != nil {
			return fmt.Errorf("decoys: write %s: %w", name, err)
		}
	}

	// Copy minimal runtime loader and NSS files when present on the host.
	for _, name := range []string{"ld.so.cache", "nsswitch.conf"} {
		src := filepath.Join("/etc", name)
		dst := filepath.Join(etcDir, name)
		if err := copyFileIfExists(src, dst); err != nil {
			return fmt.Errorf("decoys: copy %s: %w", src, err)
		}
	}

	// Preserve /etc/localtime as a symlink if it points into /usr, or copy it.
	if target, err := os.Readlink("/etc/localtime"); err == nil && strings.HasPrefix(target, "/usr/") {
		if err := os.Symlink(target, filepath.Join(etcDir, "localtime")); err != nil {
			return fmt.Errorf("decoys: symlink localtime: %w", err)
		}
	} else {
		if err := copyFileIfExists("/etc/localtime", filepath.Join(etcDir, "localtime")); err != nil {
			return fmt.Errorf("decoys: copy localtime: %w", err)
		}
	}

	return nil
}

// BlockedSensitiveSubdirs lists home subdirectories that must never be
// populated or exposed inside the isolated sandbox $HOME.
var BlockedSensitiveSubdirs = []string{".ssh", ".aws", ".gnupg"}

func populateSandboxHome(homeDir string, seedFiles map[string][]byte) error {
	for rel, content := range seedFiles {
		clean := filepath.Clean(rel)
		if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") || isBlockedHomePath(clean) {
			return fmt.Errorf("decoys: blocked or invalid home seed path %q", rel)
		}
		dst := filepath.Join(homeDir, clean)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return fmt.Errorf("decoys: mkdir seed %q: %w", clean, err)
		}
		if err := os.WriteFile(dst, content, 0o600); err != nil {
			return fmt.Errorf("decoys: write seed %q: %w", clean, err)
		}
	}
	return nil
}

func isBlockedHomePath(rel string) bool {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) == 0 {
		return false
	}
	for _, blocked := range BlockedSensitiveSubdirs {
		if parts[0] == blocked {
			return true
		}
	}
	return false
}

func copyFileIfExists(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return nil
}

func readTrimmed(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func sanitizeProfileName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "balanced"
	}
	return b.String()
}
