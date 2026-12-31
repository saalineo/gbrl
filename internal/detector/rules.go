package detector

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/local/gbrl/internal/interceptor"
	"gopkg.in/yaml.v3"
)

// RuleConfig defines declarative parameters for a behavioral detection rule.
type RuleConfig struct {
	ID         string   `yaml:"id"`
	Title      string   `yaml:"title"`
	Severity   Severity `yaml:"severity"`
	Window     string   `yaml:"window"`
	Threshold  int      `yaml:"threshold"`
	Classes    []string `yaml:"classes,omitempty"`
	Confidence float64  `yaml:"confidence"`
}

type rulesFile struct {
	Version int          `yaml:"version"`
	Rules   []RuleConfig `yaml:"rules"`
}

// LoadRuleConfigs reads behavioral rule definitions from a YAML file.
func LoadRuleConfigs(yamlPath string) ([]RuleConfig, error) {
	data, err := os.ReadFile(yamlPath)
	if err != nil {
		return nil, fmt.Errorf("detector: read rules %q: %w", yamlPath, err)
	}
	var rf rulesFile
	if err := yaml.Unmarshal(data, &rf); err != nil {
		return nil, fmt.Errorf("detector: parse rules %q: %w", yamlPath, err)
	}
	return rf.Rules, nil
}

// DefaultRuleConfigs returns the built-in Phase 1 behavioral rule configs.
func DefaultRuleConfigs() []RuleConfig {
	return []RuleConfig{
		{
			ID:         "identity-cluster",
			Title:      "Host & Hardware Identity Enumeration",
			Severity:   SeveritySuspicious,
			Window:     "10s",
			Threshold:  2,
			Classes:    []string{"device_id", "hardware", "mac"},
			Confidence: 0.85,
		},
		{
			ID:         "local-port-scan",
			Title:      "Localhost Port Scan",
			Severity:   SeveritySuspicious,
			Window:     "2s",
			Threshold:  5,
			Confidence: 0.90,
		},
		{
			ID:         "hardware-inventory",
			Title:      "Broad Hardware Inventory Probing",
			Severity:   SeveritySuspicious,
			Window:     "60s",
			Threshold:  4,
			Classes:    []string{"hardware", "peripheral", "input_device", "mac", "device_id"},
			Confidence: 0.80,
		},
		{
			ID:         "secret-access",
			Title:      "Credential or Browser Store Access",
			Severity:   SeverityHigh,
			Window:     "60s",
			Threshold:  1,
			Classes:    []string{"credential", "browser_store"},
			Confidence: 0.95,
		},
		{
			ID:         "persistence",
			Title:      "Persistence Mechanism Modification",
			Severity:   SeverityHigh,
			Window:     "60s",
			Threshold:  1,
			Classes:    []string{"persistence"},
			Confidence: 0.95,
		},
		{
			ID:         "anti-tamper",
			Title:      "Anti-Tamper or Debugger Probing",
			Severity:   SeveritySuspicious,
			Window:     "60s",
			Threshold:  1,
			Classes:    []string{"anti_tamper"},
			Confidence: 0.85,
		},
		{
			ID:         "collect-then-send",
			Title:      "Collect-Then-Send Exfiltration Pattern",
			Severity:   SeverityHigh,
			Window:     "60s",
			Threshold:  1,
			Classes:    []string{"device_id", "hardware", "mac", "credential"},
			Confidence: 0.90,
		},
		{
			ID:         "decoy-leaked",
			Title:      "Decoy Identifier Exfiltrated in Outbound Traffic",
			Severity:   SeverityConfirmed,
			Window:     "60s",
			Threshold:  1,
			Confidence: 1.00,
		},
	}
}

// BuildEvaluators constructs RuleEvaluators from RuleConfigs.
func BuildEvaluators(configs []RuleConfig) []RuleEvaluator {
	var out []RuleEvaluator
	for _, cfg := range configs {
		win, err := time.ParseDuration(cfg.Window)
		if err != nil || win <= 0 {
			win = WindowLong
		}
		switch cfg.ID {
		case "identity-cluster":
			out = append(out, &identityClusterRule{cfg: cfg, win: win, allowed: toSet(cfg.Classes)})
		case "local-port-scan":
			out = append(out, &localPortScanRule{cfg: cfg, win: win})
		case "hardware-inventory":
			out = append(out, &hardwareInventoryRule{cfg: cfg, win: win, allowed: toSet(cfg.Classes)})
		case "secret-access":
			out = append(out, &secretAccessRule{cfg: cfg, win: win, allowed: toSet(cfg.Classes)})
		case "persistence":
			out = append(out, &persistenceRule{cfg: cfg, win: win, allowed: toSet(cfg.Classes)})
		case "anti-tamper":
			out = append(out, &antiTamperRule{cfg: cfg, win: win, allowed: toSet(cfg.Classes)})
		case "collect-then-send":
			out = append(out, &collectThenSendRule{cfg: cfg, win: win, allowed: toSet(cfg.Classes)})
		case "decoy-leaked":
			out = append(out, &decoyLeakedRule{cfg: cfg, win: win})
		}
	}
	return out
}

// NewDefaultEngine creates an Engine configured with the built-in Phase 1 rules.
func NewDefaultEngine(classifier *Classifier) *Engine {
	return NewEngine(classifier, BuildEvaluators(DefaultRuleConfigs())...)
}

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, item := range items {
		m[item] = true
	}
	return m
}

// Rule 1: identity-cluster (>= 2 distinct identifier classes within 10s).
type identityClusterRule struct {
	cfg     RuleConfig
	win     time.Duration
	allowed map[string]bool
}

func (r *identityClusterRule) ID() string            { return r.cfg.ID }
func (r *identityClusterRule) Window() time.Duration { return r.win }

func (r *identityClusterRule) Evaluate(st *sessionState, rec interceptor.CallRecord, now time.Time) (Finding, bool) {
	if !r.allowed[rec.ResourceClass] {
		return Finding{}, false
	}
	w := st.window(r.cfg.ID, r.win)
	w.Add(rec.ResourceClass, now)
	thresh := r.cfg.Threshold
	if thresh <= 0 {
		thresh = 2
	}
	if w.Count(now) < thresh {
		return Finding{}, false
	}
	return Finding{
		RuleID:        r.cfg.ID,
		Severity:      r.cfg.Severity,
		ResourceClass: rec.ResourceClass,
		Title:         r.cfg.Title,
		Evidence:      w.Keys(now),
		Confidence:    r.cfg.Confidence,
	}, true
}

// Rule 2: local-port-scan (>= 5 distinct loopback ports within 2s).
type localPortScanRule struct {
	cfg RuleConfig
	win time.Duration
}

func (r *localPortScanRule) ID() string            { return r.cfg.ID }
func (r *localPortScanRule) Window() time.Duration { return r.win }

func (r *localPortScanRule) Evaluate(st *sessionState, rec interceptor.CallRecord, now time.Time) (Finding, bool) {
	op := interceptor.NormalizeEventName(rec.Type)
	isLoopbackConnect := op == "connect" && rec.Port > 0 && isLoopbackAddr(rec.Addr)
	isLocalPortEnum := rec.ResourceClass == "local_ports"
	if !isLoopbackConnect && !isLocalPortEnum {
		return Finding{}, false
	}

	w := st.window(r.cfg.ID, r.win)
	if isLoopbackConnect {
		w.Add(fmt.Sprintf("%s:%d", rec.Addr, rec.Port), now)
	} else {
		w.Add("enum:"+rec.Path, now)
	}

	thresh := r.cfg.Threshold
	if thresh <= 0 {
		thresh = 5
	}
	if w.Count(now) < thresh {
		return Finding{}, false
	}
	return Finding{
		RuleID:        r.cfg.ID,
		Severity:      r.cfg.Severity,
		ResourceClass: "local_ports",
		Title:         r.cfg.Title,
		Evidence:      w.Keys(now),
		Confidence:    r.cfg.Confidence,
	}, true
}

func isLoopbackAddr(addr string) bool {
	if addr == "" {
		return false
	}
	if addr == "localhost" {
		return true
	}
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

// Rule 3: hardware-inventory (>= 4 distinct hardware probes/classes in a session).
type hardwareInventoryRule struct {
	cfg     RuleConfig
	win     time.Duration
	allowed map[string]bool
}

func (r *hardwareInventoryRule) ID() string            { return r.cfg.ID }
func (r *hardwareInventoryRule) Window() time.Duration { return r.win }

func (r *hardwareInventoryRule) Evaluate(st *sessionState, rec interceptor.CallRecord, now time.Time) (Finding, bool) {
	if !r.allowed[rec.ResourceClass] {
		return Finding{}, false
	}
	w := st.window(r.cfg.ID, r.win)
	key := rec.ResourceClass
	if rec.Path != "" {
		key = rec.ResourceClass + ":" + rec.Path
	}
	w.Add(key, now)

	thresh := r.cfg.Threshold
	if thresh <= 0 {
		thresh = 4
	}
	if w.Count(now) < thresh {
		return Finding{}, false
	}
	return Finding{
		RuleID:        r.cfg.ID,
		Severity:      r.cfg.Severity,
		ResourceClass: rec.ResourceClass,
		Title:         r.cfg.Title,
		Evidence:      w.Keys(now),
		Confidence:    r.cfg.Confidence,
	}, true
}

// Rule 4: secret-access (any credential or browser_store access).
type secretAccessRule struct {
	cfg     RuleConfig
	win     time.Duration
	allowed map[string]bool
}

func (r *secretAccessRule) ID() string            { return r.cfg.ID }
func (r *secretAccessRule) Window() time.Duration { return r.win }

func (r *secretAccessRule) Evaluate(_ *sessionState, rec interceptor.CallRecord, _ time.Time) (Finding, bool) {
	if !r.allowed[rec.ResourceClass] {
		return Finding{}, false
	}
	ev := rec.Path
	if ev == "" {
		ev = rec.ResourceClass
	}
	return Finding{
		RuleID:        r.cfg.ID,
		Severity:      r.cfg.Severity,
		ResourceClass: rec.ResourceClass,
		Title:         r.cfg.Title,
		Evidence:      []string{ev},
		Confidence:    r.cfg.Confidence,
	}, true
}

// Rule 5a: persistence (write/modify on persistence paths).
type persistenceRule struct {
	cfg     RuleConfig
	win     time.Duration
	allowed map[string]bool
}

func (r *persistenceRule) ID() string            { return r.cfg.ID }
func (r *persistenceRule) Window() time.Duration { return r.win }

func (r *persistenceRule) Evaluate(_ *sessionState, rec interceptor.CallRecord, _ time.Time) (Finding, bool) {
	if !r.allowed[rec.ResourceClass] {
		return Finding{}, false
	}
	if !isWriteOrMutate(rec) {
		return Finding{}, false
	}
	ev := rec.Path
	if ev == "" {
		ev = rec.Type
	}
	return Finding{
		RuleID:        r.cfg.ID,
		Severity:      r.cfg.Severity,
		ResourceClass: rec.ResourceClass,
		Title:         r.cfg.Title,
		Evidence:      []string{ev},
		Confidence:    r.cfg.Confidence,
	}, true
}

// Linux open(2) write/mutation flags (portable constants matching <fcntl.h>).
const (
	flagO_WRONLY = 0x1
	flagO_RDWR   = 0x2
	flagO_CREAT  = 0x40
	flagO_TRUNC  = 0x200
	flagO_APPEND = 0x400
)

func isWriteOrMutate(rec interceptor.CallRecord) bool {
	op := interceptor.NormalizeEventName(rec.Type)
	switch op {
	case "write", "rename", "renameat", "renameat2", "unlink", "unlinkat":
		return true
	case "open", "openat", "openat2":
		accmode := rec.Flags & 0x3
		if accmode == flagO_WRONLY || accmode == flagO_RDWR {
			return true
		}
		if rec.Flags&(flagO_CREAT|flagO_TRUNC|flagO_APPEND) != 0 {
			return true
		}
		return false
	default:
		return false
	}
}

// Rule 5b: anti-tamper (ptrace or /proc/self/{maps,status} / securityfs probing).
type antiTamperRule struct {
	cfg     RuleConfig
	win     time.Duration
	allowed map[string]bool
}

func (r *antiTamperRule) ID() string            { return r.cfg.ID }
func (r *antiTamperRule) Window() time.Duration { return r.win }

func (r *antiTamperRule) Evaluate(_ *sessionState, rec interceptor.CallRecord, _ time.Time) (Finding, bool) {
	op := strings.ToLower(interceptor.NormalizeEventName(rec.Type))
	if op == "ptrace" || op == "sys_ptrace" {
		return Finding{
			RuleID:        r.cfg.ID,
			Severity:      r.cfg.Severity,
			ResourceClass: "anti_tamper",
			Title:         r.cfg.Title,
			Evidence:      []string{"ptrace"},
			Confidence:    r.cfg.Confidence,
		}, true
	}
	if !r.allowed[rec.ResourceClass] {
		return Finding{}, false
	}
	return Finding{
		RuleID:        r.cfg.ID,
		Severity:      r.cfg.Severity,
		ResourceClass: rec.ResourceClass,
		Title:         r.cfg.Title,
		Evidence:      []string{rec.Path},
		Confidence:    r.cfg.Confidence,
	}, true
}

// Rule 6: collect-then-send (identity/credential cluster followed by outbound upload within 60s).
type collectThenSendRule struct {
	cfg     RuleConfig
	win     time.Duration
	allowed map[string]bool
}

func (r *collectThenSendRule) ID() string            { return r.cfg.ID }
func (r *collectThenSendRule) Window() time.Duration { return r.win }

func (r *collectThenSendRule) Evaluate(st *sessionState, rec interceptor.CallRecord, now time.Time) (Finding, bool) {
	if st == nil || rec.Decision == interceptor.DecisionDeny {
		return Finding{}, false
	}
	w := st.window(r.cfg.ID, r.win)
	if rec.ResourceClass != "" && r.allowed[rec.ResourceClass] {
		w.Add(rec.ResourceClass, now)
		return Finding{}, false
	}
	if !isOutboundUploadRecord(rec) {
		return Finding{}, false
	}
	if w.Count(now) < 2 {
		return Finding{}, false
	}

	evidence := w.Keys(now)
	dest := rec.Addr
	if rec.Port > 0 {
		dest = fmt.Sprintf("%s:%d", rec.Addr, rec.Port)
	}
	if dest != "" {
		evidence = append(evidence, "upload->"+dest)
	}

	return Finding{
		RuleID:        r.cfg.ID,
		Severity:      r.cfg.Severity,
		ResourceClass: "exfiltration",
		Title:         r.cfg.Title,
		Evidence:      evidence,
		Confidence:    r.cfg.Confidence,
	}, true
}

func isOutboundUploadRecord(rec interceptor.CallRecord) bool {
	op := strings.ToLower(interceptor.NormalizeEventName(rec.Type))
	switch op {
	case "egress_http", "egress_https":
		return rec.DataSize > 0
	case "sendto", "sendmsg", "sendmmsg":
		return rec.DataSize > 0
	default:
		return false
	}
}

// Rule 7: decoy-leaked (decoy or secret pattern matched by streaming egress scanner).
type decoyLeakedRule struct {
	cfg RuleConfig
	win time.Duration
}

func (r *decoyLeakedRule) ID() string            { return r.cfg.ID }
func (r *decoyLeakedRule) Window() time.Duration { return r.win }

func (r *decoyLeakedRule) Evaluate(_ *sessionState, rec interceptor.CallRecord, _ time.Time) (Finding, bool) {
	if strings.ToLower(rec.Type) != "egress_scan_match" {
		return Finding{}, false
	}
	label := rec.Attrs["match_label"]
	encoding := rec.Attrs["encoding"]
	kind := rec.Attrs["match_kind"]

	sev := r.cfg.Severity
	title := r.cfg.Title
	ruleID := r.cfg.ID
	if kind == "secret_pattern" {
		sev = SeverityHigh
		title = "Secret Pattern Detected in Outbound Egress"
		ruleID = "secret-pattern-egress"
	}

	ev := fmt.Sprintf("%s (%s)", label, encoding)
	if rec.Addr != "" {
		ev += " -> " + rec.Addr
	}

	return Finding{
		RuleID:        ruleID,
		Severity:      sev,
		ResourceClass: "exfiltration",
		Title:         title,
		Evidence:      []string{ev},
		Confidence:    r.cfg.Confidence,
	}, true
}
