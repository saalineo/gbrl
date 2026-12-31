//go:build linux

package linux

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDecoyIdentityPersistenceAndUniqueness(t *testing.T) {
	baseDir := t.TempDir()

	id1, err := LoadOrCreateDecoyIdentity("balanced", baseDir)
	if err != nil {
		t.Fatalf("LoadOrCreateDecoyIdentity(first): %v", err)
	}
	if len(id1.MachineID) != 32 {
		t.Fatalf("MachineID length = %d, want 32 (%q)", len(id1.MachineID), id1.MachineID)
	}
	if strings.Count(id1.BootID, "-") != 4 || len(id1.BootID) != 36 {
		t.Fatalf("BootID %q is not a valid UUID", id1.BootID)
	}

	// Verify persistence file exists.
	persistedPath := filepath.Join(baseDir, "profiles", "balanced", "decoys.json")
	if _, err := os.Stat(persistedPath); err != nil {
		t.Fatalf("expected persisted decoy file at %s: %v", persistedPath, err)
	}

	// Second load must return identical machine-id and boot_id.
	id2, err := LoadOrCreateDecoyIdentity("balanced", baseDir)
	if err != nil {
		t.Fatalf("LoadOrCreateDecoyIdentity(second): %v", err)
	}
	if id1.MachineID != id2.MachineID || id1.BootID != id2.BootID || id1.Hostname != id2.Hostname {
		t.Fatalf("decoy identity changed across runs: %+v vs %+v", id1, id2)
	}

	// Must differ from real host machine-id and boot_id.
	if hostMach := readTrimmed("/etc/machine-id"); hostMach != "" && id1.MachineID == hostMach {
		t.Fatalf("decoy machine-id %q matched host machine-id", id1.MachineID)
	}
	if hostBoot := readTrimmed("/proc/sys/kernel/random/boot_id"); hostBoot != "" && id1.BootID == hostBoot {
		t.Fatalf("decoy boot_id %q matched host boot_id", id1.BootID)
	}

	// Different profile must get a distinct identity.
	idStrict, err := LoadOrCreateDecoyIdentity("strict", baseDir)
	if err != nil {
		t.Fatalf("LoadOrCreateDecoyIdentity(strict): %v", err)
	}
	if idStrict.MachineID == id1.MachineID {
		t.Fatalf("strict and balanced profiles collided on MachineID %q", idStrict.MachineID)
	}
}

func TestPrepareSandboxLayoutAndBlockedHomePaths(t *testing.T) {
	baseDir := t.TempDir()
	layout, err := PrepareSandboxLayout("balanced", baseDir, map[string][]byte{
		".config/agent/key": []byte("secret-api-key"),
	})
	if err != nil {
		t.Fatalf("PrepareSandboxLayout: %v", err)
	}
	defer layout.Cleanup()

	for _, name := range []string{"machine-id", "hostname", "passwd", "group", "hosts"} {
		if _, err := os.Stat(filepath.Join(layout.EtcDir, name)); err != nil {
			t.Errorf("missing decoy /etc/%s: %v", name, err)
		}
	}
	for _, hostOpt := range []string{"ld.so.cache", "nsswitch.conf", "localtime"} {
		if _, err := os.Stat(filepath.Join("/etc", hostOpt)); err == nil {
			if _, err := os.Lstat(filepath.Join(layout.EtcDir, hostOpt)); err != nil {
				t.Errorf("expected %s in $S/etc: %v", hostOpt, err)
			}
		}
	}

	if data, err := os.ReadFile(filepath.Join(layout.HomeDir, ".config/agent/key")); err != nil || string(data) != "secret-api-key" {
		t.Fatalf("seeded home file mismatch: %q, err=%v", string(data), err)
	}

	// Blocked sensitive home paths must be rejected.
	for _, bad := range []string{".ssh/id_rsa", ".aws/credentials", ".gnupg/secring.gpg"} {
		_, err := PrepareSandboxLayout("balanced", baseDir, map[string][]byte{
			bad: []byte("nope"),
		})
		if err == nil {
			t.Errorf("expected error when seeding blocked path %q", bad)
		}
	}
}
