package detector

import (
	"strings"
	"time"
)

// Severity indicates the risk level of a behavioral finding.
type Severity string

const (
	SeverityLow        Severity = "low"
	SeveritySuspicious Severity = "suspicious"
	SeverityHigh       Severity = "high"
	SeverityCritical   Severity = "critical"
	SeverityConfirmed  Severity = "confirmed"
)

// Finding represents a behavioral detection triggered by one or more CallRecords.
type Finding struct {
	RuleID        string    `json:"rule_id"`
	Severity      Severity  `json:"severity"`
	ResourceClass string    `json:"resource_class,omitempty"`
	Title         string    `json:"title,omitempty"`
	Evidence      []string  `json:"evidence,omitempty"`
	ProcessChain  []string  `json:"process_chain,omitempty"`
	Blocked       bool      `json:"blocked"`
	Confidence    float64   `json:"confidence"`
	Attribution   string    `json:"attribution,omitempty"`
	Timestamp     time.Time `json:"timestamp"`
}

// DetailSummary formats Evidence and ProcessChain into a concise human-readable string.
func (f Finding) DetailSummary() string {
	var parts []string
	if len(f.Evidence) > 0 {
		parts = append(parts, "evidence="+strings.Join(f.Evidence, ", "))
	}
	if len(f.ProcessChain) > 0 {
		parts = append(parts, "chain="+strings.Join(f.ProcessChain, " -> "))
	}
	if f.Blocked {
		parts = append(parts, "blocked=true")
	}
	return strings.Join(parts, "; ")
}
