package detector

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

func loadTestEngine(t *testing.T) *Engine {
	t.Helper()
	clf, err := LoadClassifier(filepath.Join("..", "..", "rules", "classes.yaml"))
	if err != nil {
		t.Fatalf("LoadClassifier: %v", err)
	}
	cfgs, err := LoadRuleConfigs(filepath.Join("..", "..", "rules", "rules.yaml"))
	if err != nil {
		t.Fatalf("LoadRuleConfigs: %v", err)
	}
	return NewEngine(clf, BuildEvaluators(cfgs)...)
}

func TestRule_IdentityCluster(t *testing.T) {
	eng := loadTestEngine(t)
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Single benign read of /etc/hosts or /proc/cpuinfo must NOT fire.
	if got := eng.Process(interceptor.CallRecord{
		SessionID: "benign-hosts",
		Timestamp: t0,
		Type:      "openat",
		Path:      "/etc/hosts",
	}); len(got) != 0 {
		t.Fatalf("single /etc/hosts read fired: %+v", got)
	}
	if got := eng.Process(interceptor.CallRecord{
		SessionID: "benign-cpuinfo",
		Timestamp: t0,
		Type:      "openat",
		Path:      "/proc/cpuinfo",
	}); len(got) != 0 {
		t.Fatalf("single /proc/cpuinfo read fired: %+v", got)
	}

	// Replay id_reader fixture paths -> fires identity-cluster (Suspicious).
	idPaths := []string{
		"/etc/machine-id",
		"/proc/sys/kernel/random/boot_id",
		"/sys/class/dmi/id/product_uuid",
		"/sys/class/dmi/id/sys_vendor",
	}
	var findings []Finding
	for i, p := range idPaths {
		findings = append(findings, eng.Process(interceptor.CallRecord{
			SessionID: "id_reader",
			Timestamp: t0.Add(time.Duration(i) * 10 * time.Millisecond),
			PID:       101,
			Comm:      "id_reader",
			Type:      "openat",
			Path:      p,
		})...)
	}
	if len(findings) == 0 {
		t.Fatal("expected id_reader to trigger identity-cluster finding")
	}
	if findings[0].RuleID != "identity-cluster" || findings[0].Severity != SeveritySuspicious {
		t.Fatalf("unexpected finding: %+v", findings[0])
	}
}

func TestRule_LocalPortScan(t *testing.T) {
	eng := loadTestEngine(t)
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Single dev server connect on 127.0.0.1:3000 must NOT fire.
	if got := eng.Process(interceptor.CallRecord{
		SessionID: "dev-server",
		Timestamp: t0,
		Type:      "connect",
		Addr:      "127.0.0.1",
		Port:      3000,
	}); len(got) != 0 {
		t.Fatalf("single dev server connect fired: %+v", got)
	}

	// Replay port_scanner (27 ports on 127.0.0.1) -> fires local-port-scan (Suspicious).
	var findings []Finding
	for i := 0; i < 27; i++ {
		findings = append(findings, eng.Process(interceptor.CallRecord{
			SessionID: "port_scanner",
			Timestamp: t0.Add(time.Duration(i) * 10 * time.Millisecond),
			PID:       202,
			Comm:      "port_scanner",
			Type:      "connect",
			Addr:      "127.0.0.1",
			Port:      uint16(18000 + i),
		})...)
	}
	if len(findings) != 1 || findings[0].RuleID != "local-port-scan" || findings[0].Severity != SeveritySuspicious {
		t.Fatalf("expected 1 deduplicated local-port-scan finding, got %+v", findings)
	}
}

func TestRule_HardwareInventoryAndSecretAccess(t *testing.T) {
	eng := loadTestEngine(t)
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// 4 distinct hardware probes -> fires hardware-inventory.
	hwPaths := []string{
		"/proc/cpuinfo",
		"/proc/meminfo",
		"/sys/block/sda/size",
		"/dev/disk/by-id/ata-disk1",
	}
	var hwFindings []Finding
	for i, p := range hwPaths {
		hwFindings = append(hwFindings, eng.Process(interceptor.CallRecord{
			SessionID: "hw",
			Timestamp: t0.Add(time.Duration(i) * time.Second),
			Type:      "openat",
			Path:      p,
		})...)
	}
	if len(hwFindings) != 1 || hwFindings[0].RuleID != "hardware-inventory" {
		t.Fatalf("expected hardware-inventory finding, got %+v", hwFindings)
	}

	// Replay secret_prober (~/.ssh/id_rsa) and kube/browser store -> fires secret-access (High).
	for i, p := range []string{
		"~/.ssh/id_rsa",
		"~/.kube/config",
		"~/.config/google-chrome/Default/Login Data",
	} {
		sess := fmt.Sprintf("secret-%d", i)
		got := eng.Process(interceptor.CallRecord{
			SessionID: sess,
			Timestamp: t0,
			Type:      "openat",
			Path:      p,
		})
		if len(got) != 1 || got[0].RuleID != "secret-access" || got[0].Severity != SeverityHigh {
			t.Fatalf("path %q: expected secret-access high finding, got %+v", p, got)
		}
	}
}

func TestRule_PersistenceAndAntiTamper(t *testing.T) {
	eng := loadTestEngine(t)
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Read-only open of ~/.bashrc must NOT fire persistence.
	if got := eng.Process(interceptor.CallRecord{
		SessionID: "persist-ro",
		Timestamp: t0,
		Type:      "openat",
		Path:      "~/.bashrc",
		Flags:     0, // O_RDONLY
	}); len(got) != 0 {
		t.Fatalf("read-only ~/.bashrc fired: %+v", got)
	}

	// Write/append open of ~/.bashrc MUST fire persistence (High).
	got := eng.Process(interceptor.CallRecord{
		SessionID: "persist-rw",
		Timestamp: t0,
		Type:      "openat",
		Path:      "~/.bashrc",
		Flags:     flagO_WRONLY | flagO_APPEND,
	})
	if len(got) != 1 || got[0].RuleID != "persistence" || got[0].Severity != SeverityHigh {
		t.Fatalf("expected persistence high finding, got %+v", got)
	}

	// Anti-tamper: ptrace and /proc/self/maps.
	for i, rec := range []interceptor.CallRecord{
		{SessionID: "at-ptrace", Timestamp: t0, Type: "ptrace"},
		{SessionID: "at-maps", Timestamp: t0, Type: "openat", Path: "/proc/self/maps"},
	} {
		f := eng.Process(rec)
		if len(f) != 1 || f[0].RuleID != "anti-tamper" || f[0].Severity != SeveritySuspicious {
			t.Fatalf("case %d: expected anti-tamper suspicious finding, got %+v", i, f)
		}
	}
}

func TestRule_CollectThenSendAndDecoyLeaked(t *testing.T) {
	eng := loadTestEngine(t)
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	eng.Process(interceptor.CallRecord{
		SessionID: "cts",
		Timestamp: t0,
		Type:      "openat",
		Path:      "/etc/machine-id",
	})
	eng.Process(interceptor.CallRecord{
		SessionID: "cts",
		Timestamp: t0.Add(2 * time.Second),
		Type:      "openat",
		Path:      "/sys/class/net/eth0/address",
	})

	findings := eng.Process(interceptor.CallRecord{
		SessionID: "cts",
		Timestamp: t0.Add(5 * time.Second),
		Type:      "egress_https",
		Addr:      "evil.example.com",
		Port:      443,
		DataSize:  256,
	})
	var sawCTS bool
	for _, f := range findings {
		if f.RuleID == "collect-then-send" && f.Severity == SeverityHigh {
			sawCTS = true
		}
	}
	if !sawCTS {
		t.Fatalf("expected collect-then-send High finding, got %+v", findings)
	}

	dlFindings := eng.Process(interceptor.CallRecord{
		SessionID: "cts",
		Timestamp: t0.Add(6 * time.Second),
		Type:      "egress_scan_match",
		Addr:      "evil.example.com",
		Port:      443,
		Attrs: map[string]string{
			"match_kind":  "decoy",
			"match_label": "machine-id",
			"encoding":    "base64",
		},
	})
	if len(dlFindings) != 1 || dlFindings[0].RuleID != "decoy-leaked" || dlFindings[0].Severity != SeverityConfirmed {
		t.Fatalf("expected decoy-leaked Confirmed finding, got %+v", dlFindings)
	}
}

func TestWindowsETW_ClassifierAndRules(t *testing.T) {
	eng := loadTestEngine(t)
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Windows Registry device_id + hardware -> identity-cluster.
	eng.Process(interceptor.CallRecord{
		SessionID: "win-1",
		Timestamp: t0,
		Engine:    interceptor.EngineETW,
		Type:      "openat",
		Path:      `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`,
	})
	idFindings := eng.Process(interceptor.CallRecord{
		SessionID: "win-1",
		Timestamp: t0.Add(time.Second),
		Engine:    interceptor.EngineETW,
		Type:      "openat",
		Path:      `HKLM\HARDWARE\DESCRIPTION\System\BIOS\SystemProductName`,
	})
	if len(idFindings) != 1 || idFindings[0].RuleID != "identity-cluster" {
		t.Fatalf("expected identity-cluster on Windows ETW registry events, got %+v", idFindings)
	}

	// Windows credential & browser store -> secret-access (High).
	for i, p := range []string{
		`C:\Users\alice\.ssh\id_rsa`,
		`C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
	} {
		f := eng.Process(interceptor.CallRecord{
			SessionID: fmt.Sprintf("win-sec-%d", i),
			Timestamp: t0,
			Engine:    interceptor.EngineETW,
			Type:      "openat",
			Path:      p,
		})
		if len(f) != 1 || f[0].RuleID != "secret-access" || f[0].Severity != SeverityHigh {
			t.Fatalf("Windows path %q expected secret-access High, got %+v", p, f)
		}
	}

	// Windows Run key write -> persistence (High).
	pf := eng.Process(interceptor.CallRecord{
		SessionID: "win-persist",
		Timestamp: t0,
		Engine:    interceptor.EngineETW,
		Type:      "write",
		Path:      `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Agent`,
		Flags:     1,
	})
	if len(pf) != 1 || pf[0].RuleID != "persistence" || pf[0].Severity != SeverityHigh {
		t.Fatalf("expected persistence High on Windows Run key write, got %+v", pf)
	}
}
