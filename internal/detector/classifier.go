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
	if strings.HasPrefix(p, "~/") || p == "~" {
		return p
	}
	return path.Clean(p)
}

func expandHome(pattern, homeDir string) string {
	if homeDir == "" || !strings.HasPrefix(pattern, "~/") {
		return pattern
	}
	return strings.TrimRight(homeDir, "/") + pattern[1:]
}

func matchesRule(r Rule, p, target, homeDir string) bool {
	if p != "" {
		for _, pref := range r.Prefixes {
			if strings.HasPrefix(p, pref) {
				return true
			}
			if expanded := expandHome(pref, homeDir); expanded != pref && strings.HasPrefix(p, expanded) {
				return true
			}
		}
		for _, g := range r.Globs {
			if ok, _ := path.Match(g, p); ok {
				return true
			}
			if expanded := expandHome(g, homeDir); expanded != g {
				if ok, _ := path.Match(expanded, p); ok {
					return true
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
