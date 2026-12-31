package detector

import (
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/local/gbrl/internal/interceptor"
	"gopkg.in/yaml.v3"
)

// Rule defines matching criteria for a single cross-platform resource class.
type Rule struct {
	Name     string   `yaml:"name"`
	Prefixes []string `yaml:"prefixes,omitempty"`
	Globs    []string `yaml:"globs,omitempty"`
	Ops      []string `yaml:"ops,omitempty"`
	Targets  []string `yaml:"targets,omitempty"`
}

type ruleFile struct {
	Version int    `yaml:"version"`
	Classes []Rule `yaml:"classes"`
}

// Classifier maps CallRecord events to a ResourceClass using ordered rules.
type Classifier struct {
	rules   []Rule
	homeDir string
}

// LoadClassifier reads resource class rules from a YAML file.
func LoadClassifier(yamlPath string) (*Classifier, error) {
	data, err := os.ReadFile(yamlPath)
	if err != nil {
		return nil, fmt.Errorf("detector: read rules %q: %w", yamlPath, err)
	}
	return ParseClassifier(data)
}

// ParseClassifier builds a Classifier from raw YAML bytes.
func ParseClassifier(data []byte) (*Classifier, error) {
	var rf ruleFile
	if err := yaml.Unmarshal(data, &rf); err != nil {
		return nil, fmt.Errorf("detector: parse rules: %w", err)
	}
	home, _ := os.UserHomeDir()
	return &Classifier{
		rules:   rf.Classes,
		homeDir: home,
	}, nil
}

// Classify maps rec (using Path, Type/op, and Addr/target) to the first
// matching ResourceClass, or "" when no rule matches.
func (c *Classifier) Classify(rec interceptor.CallRecord) string {
	if c == nil {
		return ""
	}
	if rec.ResourceClass != "" {
		return rec.ResourceClass
	}

	p := normalizePath(rec.Path)
	op := interceptor.NormalizeEventName(rec.Type)
	target := rec.Addr

	for _, r := range c.rules {
		if len(r.Ops) > 0 && !containsString(r.Ops, op) {
			continue
		}
		if matchesRule(r, p, target, c.homeDir) {
			return r.Name
		}
	}
	return ""
}

func normalizePath(p string) string {
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	upper := strings.ToUpper(p)
	switch {
	case strings.HasPrefix(upper, "/REGISTRY/MACHINE/"):
		p = "HKLM/" + p[len("/REGISTRY/MACHINE/"):]
	case strings.HasPrefix(upper, "/REGISTRY/USER/"):
		p = "HKCU/" + p[len("/REGISTRY/USER/"):]
	case strings.HasPrefix(upper, "%USERPROFILE%/"):
		p = "~/" + p[len("%USERPROFILE%/"):]
	}
	if strings.HasPrefix(p, "~/") || p == "~" {
		return p
	}
	return path.Clean(p)
}

func isWindowsPath(p string) bool {
	if strings.HasPrefix(p, "HKLM/") || strings.HasPrefix(p, "HKCU/") || strings.HasPrefix(p, "%") {
		return true
	}
	return len(p) >= 3 && p[1] == ':' && p[2] == '/'
}

func expandHome(pattern, homeDir string) string {
	if homeDir == "" || !strings.HasPrefix(pattern, "~/") {
		return pattern
	}
	return strings.TrimRight(strings.ReplaceAll(homeDir, "\\", "/"), "/") + pattern[1:]
}

func matchesRule(r Rule, p, target, homeDir string) bool {
	if p != "" {
		win := isWindowsPath(p)
		pLower := strings.ToLower(p)

		for _, pref := range r.Prefixes {
			normPref := strings.ReplaceAll(pref, "\\", "/")
			if strings.HasPrefix(p, normPref) || (win && strings.HasPrefix(pLower, strings.ToLower(normPref))) {
				return true
			}
			if expanded := expandHome(normPref, homeDir); expanded != normPref {
				if strings.HasPrefix(p, expanded) || (win && strings.HasPrefix(pLower, strings.ToLower(expanded))) {
					return true
				}
			}
		}
		for _, g := range r.Globs {
			normGlob := strings.ReplaceAll(g, "\\", "/")
			if ok, _ := path.Match(normGlob, p); ok {
				return true
			}
			if win {
				if ok, _ := path.Match(strings.ToLower(normGlob), pLower); ok {
					return true
				}
			}
			if expanded := expandHome(normGlob, homeDir); expanded != normGlob {
				if ok, _ := path.Match(expanded, p); ok {
					return true
				}
				if win {
					if ok, _ := path.Match(strings.ToLower(expanded), pLower); ok {
						return true
					}
				}
			}
		}
	}
	if target != "" {
		for _, t := range r.Targets {
			if ok, _ := path.Match(t, target); ok || strings.HasPrefix(target, t) {
				return true
			}
		}
	}
	return false
}

func containsString(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}
