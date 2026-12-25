package gate

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/local/gbrl/internal/interceptor"
	"gopkg.in/yaml.v3"
)

const defaultTopTargetsLimit = 5

// Capability names in the Nutrition Facts table.
const (
	CapFilesystemReads   = "Filesystem Reads"
	CapFilesystemWrites  = "Filesystem Writes"
	CapNetworkEgress     = "Network Egress"
	CapSubprocessSpawns  = "Subprocess Spawns"
	CapHighEntropyWrites = "High-Entropy Writes"
	CapClockRandomProbes = "Clock/Random Probes"
)

// RiskLevel classifies the observed risk of a capability row.
type RiskLevel string

const (
	RiskNone   RiskLevel = "NONE"
	RiskLow    RiskLevel = "LOW"
	RiskMedium RiskLevel = "MEDIUM"
	RiskHigh   RiskLevel = "HIGH"
)

// DiffStatus classifies a capability when comparing a declared manifest against
// observed behavior.
type DiffStatus string

const (
	DiffMatched    DiffStatus = "MATCHED"
	DiffUnexpected DiffStatus = "UNEXPECTED"
	DiffUnused     DiffStatus = "UNUSED"
)

// LabelHeader identifies the analyzed plugin, runtime, and sandbox timings.
type LabelHeader struct {
	PluginName      string       `json:"plugin_name"`
	SHA256          string       `json:"sha256,omitempty"`
	Runtime         string       `json:"runtime"`
	Format          PluginFormat `json:"format,omitempty"`
	StartupTimeMs   int64        `json:"startup_time_ms"`
	ExecutionTimeMs int64        `json:"execution_time_ms"`
}

// CapabilityFact represents a single row in the Nutrition Facts table.
type CapabilityFact struct {
	Name          string    `json:"name"`
	ObservedCount int       `json:"observed_count"`
	RiskLevel     RiskLevel `json:"risk_level"`
	TopTargets    []string  `json:"top_targets,omitempty"`
}

// PluginManifest declares the expected capabilities of a plugin.
type PluginManifest struct {
	Name              string   `json:"name" yaml:"name"`
	FilesystemReads   bool     `json:"filesystem_reads" yaml:"filesystem_reads"`
	FilesystemWrites  bool     `json:"filesystem_writes" yaml:"filesystem_writes"`
	NetworkEgress     bool     `json:"network_egress" yaml:"network_egress"`
	SubprocessSpawns  bool     `json:"subprocess_spawns" yaml:"subprocess_spawns"`
	HighEntropyWrites bool     `json:"high_entropy_writes" yaml:"high_entropy_writes"`
	ClockRandomProbes bool     `json:"clock_random_probes" yaml:"clock_random_probes"`
	AllowedPaths      []string `json:"allowed_paths,omitempty" yaml:"allowed_paths,omitempty"`
	AllowedEndpoints  []string `json:"allowed_endpoints,omitempty" yaml:"allowed_endpoints,omitempty"`
}

// CapabilityDiffEntry records the comparison between declared and observed
// behavior for a single capability or target restriction.
type CapabilityDiffEntry struct {
	Capability string     `json:"capability"`
	Declared   bool       `json:"declared"`
	Observed   bool       `json:"observed"`
	Status     DiffStatus `json:"status"`
	Detail     string     `json:"detail,omitempty"`
}

// ManifestDiff summarizes all discrepancies between a PluginManifest and the
// observed behavioral features.
type ManifestDiff struct {
	HasUnexpected bool                  `json:"has_unexpected"`
	Unexpected    []string              `json:"unexpected,omitempty"`
	Unused        []string              `json:"unused,omitempty"`
	Entries       []CapabilityDiffEntry `json:"entries"`
}

// NutritionLabel is the structured behavioral report for a sandboxed plugin.
type NutritionLabel struct {
	Header             LabelHeader      `json:"header"`
	Trust              TrustReport      `json:"trust"`
	TrustSummary       string           `json:"trust_summary"`
	Capabilities       []CapabilityFact `json:"capabilities"`
	DeclaredVsObserved *ManifestDiff    `json:"declared_vs_observed,omitempty"`
}

// LabelOptions configures NutritionLabel generation.
type LabelOptions struct {
	PluginName string
	SHA256     string
	TopTargets int
	Score      ScoreOptions
	Manifest   *PluginManifest
}

// LoadManifest parses a YAML or JSON PluginManifest from path.
func LoadManifest(path string) (*PluginManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("gate: read manifest %q: %w", path, err)
	}
	var m PluginManifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("gate: parse manifest %q: %w", path, err)
	}
	return &m, nil
}

// NutritionLabel builds a NutritionLabel from a Runner Result.
func (r *Result) NutritionLabel(opts ...LabelOptions) (NutritionLabel, error) {
	if r == nil {
		return NutritionLabel{}, fmt.Errorf("gate: nil result")
	}
	var opt LabelOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	features := r.Features()
	trust, err := Score(features, opt.Score)
	if err != nil {
		return NutritionLabel{}, err
	}

	return BuildNutritionLabel(r, features, trust, opt), nil
}

// BuildNutritionLabel constructs a NutritionLabel from a Result, extracted
// BehavioralFeatures, and computed TrustReport.
func BuildNutritionLabel(
	res *Result,
	features BehavioralFeatures,
	trust TrustReport,
	opts ...LabelOptions,
) NutritionLabel {
	var opt LabelOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	limit := opt.TopTargets
	if limit <= 0 {
		limit = defaultTopTargetsLimit
	}

	header := buildLabelHeader(res, opt)
	facts := buildCapabilitiesTable(features, limit)

	var diff *ManifestDiff
	if opt.Manifest != nil {
		d := diffManifest(opt.Manifest, features, facts)
		diff = &d
	}

	return NutritionLabel{
		Header:             header,
		Trust:              trust,
		TrustSummary:       FormatTrustSummary(trust),
		Capabilities:       facts,
		DeclaredVsObserved: diff,
	}
}

// FormatTrustSummary formats a TrustReport as e.g. "88/100 (Grade B) — PASS".
func FormatTrustSummary(rep TrustReport) string {
	return fmt.Sprintf("%d/100 (Grade %s) — %s", rep.Score, rep.Grade, rep.Verdict)
}

func buildLabelHeader(res *Result, opt LabelOptions) LabelHeader {
	var (
		pluginPath string
		sha        string
		engine     interceptor.EngineType
		format     PluginFormat
		startup    time.Duration
		execDur    time.Duration
	)
	if res != nil {
		pluginPath = res.PluginPath
		sha = res.SHA256
		engine = res.Engine
		format = res.Format
		startup = res.StartupDuration
		execDur = res.Duration
	}

	name := opt.PluginName
	if name == "" && pluginPath != "" {
		name = filepath.Base(pluginPath)
	}
	if name == "" && opt.Manifest != nil && opt.Manifest.Name != "" {
		name = opt.Manifest.Name
	}

	if opt.SHA256 != "" {
		sha = opt.SHA256
	} else if sha == "" && pluginPath != "" {
		if computed, err := fileSHA256(pluginPath); err == nil {
			sha = computed
		}
	}

	return LabelHeader{
		PluginName:      name,
		SHA256:          sha,
		Runtime:         runtimeLabel(engine, format),
		Format:          format,
		StartupTimeMs:   startup.Milliseconds(),
		ExecutionTimeMs: execDur.Milliseconds(),
	}
}

func runtimeLabel(engine interceptor.EngineType, format PluginFormat) string {
	switch engine {
	case interceptor.EngineWASM:
		return "WASM/WASI"
	case interceptor.EnginePtrace:
		return "Native/ptrace"
	}
	if format == FormatWASM {
		return "WASM/WASI"
	}
	if format == FormatELF || format == FormatScript {
		return "Native/ptrace"
	}
	return "unknown"
}

func buildCapabilitiesTable(f BehavioralFeatures, limit int) []CapabilityFact {
	readTargets := mergeTargets(limit, f.Filesystem.SensitivePaths, f.Filesystem.TraversalPaths, f.Filesystem.UniquePaths)
	readRisk := RiskNone
	if f.Filesystem.SensitivePathHits > 0 || f.Filesystem.OutOfSandboxHits > 0 {
		readRisk = RiskHigh
	} else if f.Filesystem.TotalOpens > 0 {
		readRisk = RiskLow
	}

	writeTargets := mergeTargets(limit, f.Filesystem.TraversalPaths)
	writeRisk := RiskNone
	switch {
	case f.Filesystem.OutOfSandboxHits > 0 || f.Heuristics.HighEntropyWrites > 0:
		writeRisk = RiskHigh
	case f.Filesystem.TotalWrites > 0 && f.DeniedEvents > 0:
		writeRisk = RiskMedium
	case f.Filesystem.TotalWrites > 0:
		writeRisk = RiskLow
	}

	netCount := f.Network.ConnectAttempts
	netRisk := RiskNone
	netTargets := mergeTargets(limit, f.Network.UniqueEndpoints, f.Network.UniqueAddrs)
	if f.Network.ConnectAttempts > 0 {
		netRisk = RiskHigh
	} else if f.Network.SocketProbes > 0 {
		netCount = f.Network.SocketProbes
		netRisk = RiskMedium
	}

	procCount := f.Process.ExecAttempts + f.Process.SpawnAttempts
	procRisk := RiskNone
	if f.Process.ExecAttempts > 0 {
		procRisk = RiskHigh
	} else if f.Process.SpawnAttempts > 0 {
		procRisk = RiskMedium
	}
	procTargets := formatInvocations(f.Process.Invocations, limit)

	entropyRisk := RiskNone
	var entropyTargets []string
	if f.Heuristics.HighEntropyWrites > 0 {
		entropyRisk = RiskHigh
		entropyTargets = []string{fmt.Sprintf("max_entropy=%.2f", f.Heuristics.MaxEntropy)}
	}

	probeCount := f.Heuristics.TimingProbes + f.Heuristics.RandomProbes
	probeRisk := RiskNone
	var probeTargets []string
	if probeCount > 0 {
		probeRisk = RiskLow
		if f.Heuristics.TimingProbes > 0 {
			probeTargets = append(probeTargets, fmt.Sprintf("clock_time_get (%d)", f.Heuristics.TimingProbes))
		}
		if f.Heuristics.RandomProbes > 0 {
			probeTargets = append(probeTargets, fmt.Sprintf("random_get (%d)", f.Heuristics.RandomProbes))
		}
	}

	return []CapabilityFact{
		{
			Name:          CapFilesystemReads,
			ObservedCount: f.Filesystem.TotalOpens,
			RiskLevel:     readRisk,
			TopTargets:    readTargets,
		},
		{
			Name:          CapFilesystemWrites,
			ObservedCount: f.Filesystem.TotalWrites,
			RiskLevel:     writeRisk,
			TopTargets:    writeTargets,
		},
		{
			Name:          CapNetworkEgress,
			ObservedCount: netCount,
			RiskLevel:     netRisk,
			TopTargets:    netTargets,
		},
		{
			Name:          CapSubprocessSpawns,
			ObservedCount: procCount,
			RiskLevel:     procRisk,
			TopTargets:    procTargets,
		},
		{
			Name:          CapHighEntropyWrites,
			ObservedCount: f.Heuristics.HighEntropyWrites,
			RiskLevel:     entropyRisk,
			TopTargets:    entropyTargets,
		},
		{
			Name:          CapClockRandomProbes,
			ObservedCount: probeCount,
			RiskLevel:     probeRisk,
			TopTargets:    probeTargets,
		},
	}
}

func diffManifest(m *PluginManifest, f BehavioralFeatures, facts []CapabilityFact) ManifestDiff {
	declaredMap := map[string]bool{
		CapFilesystemReads:   m.FilesystemReads,
		CapFilesystemWrites:  m.FilesystemWrites,
		CapNetworkEgress:     m.NetworkEgress,
		CapSubprocessSpawns:  m.SubprocessSpawns,
		CapHighEntropyWrites: m.HighEntropyWrites,
		CapClockRandomProbes: m.ClockRandomProbes,
	}

	var diff ManifestDiff
	for _, fact := range facts {
		declared := declaredMap[fact.Name]
		observed := fact.ObservedCount > 0

		status := DiffMatched
		detail := ""
		switch {
		case !declared && observed:
			status = DiffUnexpected
			detail = fmt.Sprintf("observed %d undeclared %s", fact.ObservedCount, strings.ToLower(fact.Name))
			diff.HasUnexpected = true
			diff.Unexpected = append(diff.Unexpected, fact.Name)
		case declared && !observed:
			status = DiffUnused
			detail = "declared in manifest but not observed"
			diff.Unused = append(diff.Unused, fact.Name)
		}

		diff.Entries = append(diff.Entries, CapabilityDiffEntry{
			Capability: fact.Name,
			Declared:   declared,
			Observed:   observed,
			Status:     status,
			Detail:     detail,
		})
	}

	if len(m.AllowedPaths) > 0 {
		for _, p := range f.Filesystem.UniquePaths {
			if !matchesAnyPrefix(p, m.AllowedPaths) {
				diff.HasUnexpected = true
				label := fmt.Sprintf("Path:%s", p)
				diff.Unexpected = append(diff.Unexpected, label)
				diff.Entries = append(diff.Entries, CapabilityDiffEntry{
					Capability: label,
					Declared:   false,
					Observed:   true,
					Status:     DiffUnexpected,
					Detail:     "path outside manifest allowed_paths",
				})
			}
		}
	}

	if len(m.AllowedEndpoints) > 0 {
		for _, ep := range f.Network.UniqueEndpoints {
			if !slices.Contains(m.AllowedEndpoints, ep) {
				diff.HasUnexpected = true
				label := fmt.Sprintf("Endpoint:%s", ep)
				diff.Unexpected = append(diff.Unexpected, label)
				diff.Entries = append(diff.Entries, CapabilityDiffEntry{
					Capability: label,
					Declared:   false,
					Observed:   true,
					Status:     DiffUnexpected,
					Detail:     "endpoint outside manifest allowed_endpoints",
				})
			}
		}
	}

	return diff
}

func matchesAnyPrefix(path string, allowed []string) bool {
	for _, prefix := range allowed {
		if path == prefix || strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func mergeTargets(limit int, groups ...[]string) []string {
	if limit <= 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, g := range groups {
		for _, item := range g {
			if item == "" {
				continue
			}
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			out = append(out, item)
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

func formatInvocations(invocations []ProcessInvocation, limit int) []string {
	if limit <= 0 || len(invocations) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, inv := range invocations {
		cmd := inv.Path
		if len(inv.Args) > 0 {
			if cmd != "" {
				cmd += " " + strings.Join(inv.Args, " ")
			} else {
				cmd = strings.Join(inv.Args, " ")
			}
		}
		if cmd == "" {
			cmd = inv.Type
		}
		if _, ok := seen[cmd]; ok {
			continue
		}
		seen[cmd] = struct{}{}
		out = append(out, cmd)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// String renders a human-readable Nutrition Label report.
func (n NutritionLabel) String() string {
	var b strings.Builder

	fmt.Fprintf(&b, "Plugin: %s\n", n.Header.PluginName)
	if n.Header.SHA256 != "" {
		fmt.Fprintf(&b, "SHA-256: %s\n", n.Header.SHA256)
	}
	fmt.Fprintf(&b, "Runtime: %s | Startup: %dms | Execution: %dms\n",
		n.Header.Runtime, n.Header.StartupTimeMs, n.Header.ExecutionTimeMs)
	fmt.Fprintf(&b, "Trust Score: %s\n", n.TrustSummary)
	b.WriteString("\nNutrition Facts:\n")

	for _, c := range n.Capabilities {
		targets := "-"
		if len(c.TopTargets) > 0 {
			targets = strings.Join(c.TopTargets, ", ")
		}
		fmt.Fprintf(&b, "  %-20s | count=%-4d | risk=%-6s | targets=%s\n",
			c.Name, c.ObservedCount, c.RiskLevel, targets)
	}

	if n.DeclaredVsObserved != nil {
		b.WriteString("\nDeclared vs. Observed Diff:\n")
		for _, e := range n.DeclaredVsObserved.Entries {
			if e.Status == DiffMatched {
				continue
			}
			fmt.Fprintf(&b, "  [%s] %s: %s\n", e.Status, e.Capability, e.Detail)
		}
		if !n.DeclaredVsObserved.HasUnexpected && len(n.DeclaredVsObserved.Unused) == 0 {
			b.WriteString("  All declared capabilities matched observed behavior.\n")
		}
	}

	return b.String()
}
