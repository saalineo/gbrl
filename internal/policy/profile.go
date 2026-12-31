package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ContainmentProfile configures sandbox isolation, Landlock, seccomp, and
// network/filesystem defaults for a gbrl-watch session.
type ContainmentProfile struct {
	Name         string   `yaml:"-" json:"name"`
	Description  string   `yaml:"description" json:"description"`
	Containment  bool     `yaml:"containment" json:"containment"`
	Landlock     bool     `yaml:"landlock" json:"landlock"`
	SeccompBlock bool     `yaml:"seccomp_block" json:"seccomp_block"`
	Network      string   `yaml:"network" json:"network"`
	AllowRO               []string `yaml:"allow_ro" json:"allow_ro,omitempty"`
	AllowRW               []string `yaml:"allow_rw" json:"allow_rw,omitempty"`
	AllowEnv              []string `yaml:"allow_env" json:"allow_env,omitempty"`
	AllowWorkspaceSecrets bool     `yaml:"allow_workspace_secrets" json:"allow_workspace_secrets,omitempty"`
}

// Grant represents a parsed --allow capability grant applied to a profile.
type Grant struct {
	Kind      string `json:"kind"`
	Value     string `json:"value"`
	Raw       string `json:"raw"`
	Dangerous bool   `json:"dangerous,omitempty"`
	Warning   string `json:"warning,omitempty"`
}

type rawProfilesFile struct {
	Version  int                           `yaml:"version"`
	Profiles map[string]ContainmentProfile `yaml:"profiles"`
}

// DefaultProfiles returns the built-in observe, balanced, and strict profiles.
func DefaultProfiles() map[string]ContainmentProfile {
	return map[string]ContainmentProfile{
		"observe": {
			Name:        "observe",
			Description: "Observe-only ptrace telemetry without sandbox isolation",
			Containment: false,
			Network:     "allow",
		},
		"balanced": {
			Name:         "balanced",
			Description:  "Isolated bubblewrap + Landlock + seccomp with workspace RW",
			Containment:  true,
			Landlock:     true,
			SeccompBlock: true,
			Network:      "unshare",
		},
		"strict": {
			Name:         "strict",
			Description:  "Maximum isolation: minimal /etc, unshared network, strict Landlock and seccomp",
			Containment:  true,
			Landlock:     true,
			SeccompBlock: true,
			Network:      "unshare",
		},
	}
}

// LoadProfiles reads containment profiles from path, falling back to
// DefaultProfiles when path is empty.
func LoadProfiles(path string) (map[string]ContainmentProfile, error) {
	profiles := DefaultProfiles()
	if path == "" {
		return profiles, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read profiles %q: %w", path, err)
	}
	var raw rawProfilesFile
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse profiles %q: %w", path, err)
	}
	for name, prof := range raw.Profiles {
		prof.Name = name
		if prof.Network == "" {
			if prof.Containment {
				prof.Network = "unshare"
			} else {
				prof.Network = "allow"
			}
		}
		profiles[name] = prof
	}
	return profiles, nil
}

// ResolveProfile loads profiles from path (or defaults if path is empty or
// missing when defaultFallback is true) and returns the named profile.
func ResolveProfile(path, name string) (ContainmentProfile, error) {
	if name == "" || name == "default" {
		name = "observe"
	}
	profiles := DefaultProfiles()
	if path != "" {
		if _, err := os.Stat(path); err == nil {
			loaded, loadErr := LoadProfiles(path)
			if loadErr != nil {
				return ContainmentProfile{}, loadErr
			}
			profiles = loaded
		}
	}
	prof, ok := profiles[name]
	if !ok {
		return ContainmentProfile{}, fmt.Errorf("unknown profile %q", name)
	}
	prof.Name = name
	return prof, nil
}

// ParseGrant parses a single --allow grant specification (e.g., "git-push",
// "toolchain=/opt/rust", "env=OPENAI_API_KEY", "docker-socket").
func ParseGrant(raw string) (Grant, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Grant{}, fmt.Errorf("empty --allow grant")
	}

	key, val, hasVal := strings.Cut(trimmed, "=")
	key = strings.ToLower(strings.TrimSpace(key))
	val = strings.TrimSpace(val)

	switch key {
	case "git-push", "net", "network":
		return Grant{Kind: "net", Value: key, Raw: trimmed}, nil
	case "toolchain", "ro":
		if !hasVal || val == "" || !filepath.IsAbs(val) {
			return Grant{}, fmt.Errorf("grant %q requires an absolute path", trimmed)
		}
		return Grant{Kind: "fs-ro", Value: filepath.Clean(val), Raw: trimmed}, nil
	case "rw":
		if !hasVal || val == "" || !filepath.IsAbs(val) {
			return Grant{}, fmt.Errorf("grant %q requires an absolute path", trimmed)
		}
		return Grant{Kind: "fs-rw", Value: filepath.Clean(val), Raw: trimmed}, nil
	case "env":
		if !hasVal || val == "" {
			return Grant{}, fmt.Errorf("grant %q requires an environment variable name", trimmed)
		}
		return Grant{Kind: "env", Value: val, Raw: trimmed}, nil
	case "docker-socket", "docker":
		sock := "/var/run/docker.sock"
		if hasVal && val != "" {
			sock = filepath.Clean(val)
		}
		return Grant{
			Kind:      "docker-socket",
			Value:     sock,
			Raw:       trimmed,
			Dangerous: true,
			Warning:   fmt.Sprintf("DANGEROUS GRANT: %q exposes host-root-equivalent Docker socket (%s)", trimmed, sock),
		}, nil
	case "ssh-agent":
		return Grant{
			Kind:      "ssh-agent",
			Value:     "SSH_AUTH_SOCK",
			Raw:       trimmed,
			Dangerous: true,
			Warning:   "DANGEROUS GRANT: ssh-agent exposes host SSH signing keys to the sandbox",
		}, nil
	case "dbus":
		return Grant{
			Kind:      "dbus",
			Value:     "DBUS_SESSION_BUS_ADDRESS",
			Raw:       trimmed,
			Dangerous: true,
			Warning:   "DANGEROUS GRANT: dbus exposes host desktop session bus to the sandbox",
		}, nil
	case "workspace-secrets":
		return Grant{
			Kind:      "workspace-secrets",
			Value:     "workspace-secrets",
			Raw:       trimmed,
			Dangerous: true,
			Warning:   "DANGEROUS GRANT: workspace-secrets exposes .env, *.pem, *.key, and id_* files inside workspace",
		}, nil
	default:
		return Grant{}, fmt.Errorf("unsupported --allow grant %q", trimmed)
	}
}

// ApplyGrants applies parsed grants onto prof and returns any dangerous-grant warnings.
func ApplyGrants(prof *ContainmentProfile, grants []Grant) []string {
	var warnings []string
	for _, g := range grants {
		if g.Dangerous && g.Warning != "" {
			warnings = append(warnings, g.Warning)
		}
		switch g.Kind {
		case "net":
			prof.Network = "allow"
		case "fs-ro":
			prof.AllowRO = append(prof.AllowRO, g.Value)
		case "fs-rw", "docker-socket":
			prof.AllowRW = append(prof.AllowRW, g.Value)
		case "env":
			prof.AllowEnv = append(prof.AllowEnv, g.Value)
		case "workspace-secrets":
			prof.AllowWorkspaceSecrets = true
		}
	}
	return warnings
}
