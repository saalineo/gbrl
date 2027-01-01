package policy

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadProfilesAndResolve(t *testing.T) {
	profilesPath := filepath.Join("..", "..", "rules", "profiles.yaml")
	profs, err := LoadProfiles(profilesPath)
	if err != nil {
		t.Fatalf("LoadProfiles: %v", err)
	}
	for _, name := range []string{"observe", "balanced", "strict"} {
		p, ok := profs[name]
		if !ok {
			t.Fatalf("missing profile %q", name)
		}
		if name == "observe" && p.Containment {
			t.Errorf("observe profile must have containment=false")
		}
		if name != "observe" && (!p.Containment || !p.Landlock || !p.SeccompBlock) {
			t.Errorf("%s profile expected containment/landlock/seccomp_block=true, got %+v", name, p)
		}
	}

	resolved, err := ResolveProfile(profilesPath, "balanced")
	if err != nil {
		t.Fatalf("ResolveProfile(balanced): %v", err)
	}
	if resolved.Network != "unshare" {
		t.Errorf("balanced network = %q, want unshare", resolved.Network)
	}
}

func TestParseAndApplyGrants(t *testing.T) {
	prof, err := ResolveProfile("", "strict")
	if err != nil {
		t.Fatalf("ResolveProfile: %v", err)
	}

	gPush, err := ParseGrant("git-push")
	if err != nil {
		t.Fatalf("ParseGrant(git-push): %v", err)
	}
	toolchainPath := "/opt/rust"
	if runtime.GOOS == "windows" {
		toolchainPath = `C:\opt\rust`
	}
	gToolchain, err := ParseGrant("toolchain=" + toolchainPath)
	if err != nil {
		t.Fatalf("ParseGrant(toolchain): %v", err)
	}
	gDocker, err := ParseGrant("docker-socket")
	if err != nil {
		t.Fatalf("ParseGrant(docker-socket): %v", err)
	}
	if !gDocker.Dangerous || !strings.Contains(gDocker.Warning, "DANGEROUS GRANT") {
		t.Fatalf("expected dangerous warning on docker-socket grant, got %+v", gDocker)
	}

	warnings := ApplyGrants(&prof, []Grant{gPush, gToolchain, gDocker})
	if len(warnings) != 1 {
		t.Fatalf("warnings count = %d, want 1 (%v)", len(warnings), warnings)
	}
	if prof.Network != "allow" {
		t.Errorf("expected network=allow after git-push grant, got %q", prof.Network)
	}
	if len(prof.AllowRO) != 1 || prof.AllowRO[0] != toolchainPath {
		t.Errorf("AllowRO = %v, want [%s]", prof.AllowRO, toolchainPath)
	}
	if len(prof.AllowRW) != 1 || prof.AllowRW[0] != "/var/run/docker.sock" {
		t.Errorf("AllowRW = %v, want [/var/run/docker.sock]", prof.AllowRW)
	}

	if _, err := ParseGrant("toolchain=relative/path"); err == nil {
		t.Error("expected error for relative toolchain path")
	}
}
