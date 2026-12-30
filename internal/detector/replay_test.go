package detector

import (
	"fmt"
	"testing"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

func TestReplay_BenignToolchainsZeroFalsePositives(t *testing.T) {
	t0 := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)

	traces := map[string][]interceptor.CallRecord{
		"git_workflow": {
			{Timestamp: t0, PID: 100, Comm: "git", Type: "execve", Path: "/usr/bin/git"},
			{Timestamp: t0.Add(5 * time.Millisecond), PID: 100, Comm: "git", Type: "openat", Path: "/workspace/.git/HEAD"},
			{Timestamp: t0.Add(10 * time.Millisecond), PID: 100, Comm: "git", Type: "openat", Path: "/workspace/.git/index"},
			{Timestamp: t0.Add(15 * time.Millisecond), PID: 100, Comm: "git", Type: "openat", Path: "/etc/gitconfig"},
			{Timestamp: t0.Add(20 * time.Millisecond), PID: 100, Comm: "git", Type: "openat", Path: "/home/dev/.gitconfig"},
			{Timestamp: t0.Add(25 * time.Millisecond), PID: 100, Comm: "git", Type: "openat", Path: "/etc/hosts"},
			{Timestamp: t0.Add(30 * time.Millisecond), PID: 100, Comm: "git", Type: "connect", Addr: "127.0.0.1", Port: 9418},
		},
		"npm_install": {
			{Timestamp: t0, PID: 200, Comm: "node", Type: "execve", Path: "/usr/bin/node"},
			{Timestamp: t0.Add(5 * time.Millisecond), PID: 200, Comm: "node", Type: "openat", Path: "/workspace/package.json"},
			{Timestamp: t0.Add(10 * time.Millisecond), PID: 200, Comm: "node", Type: "openat", Path: "/workspace/package-lock.json"},
			{Timestamp: t0.Add(15 * time.Millisecond), PID: 200, Comm: "node", Type: "openat", Path: "/proc/cpuinfo"},
			{Timestamp: t0.Add(20 * time.Millisecond), PID: 200, Comm: "node", Type: "openat", Path: "/etc/localtime"},
			{Timestamp: t0.Add(25 * time.Millisecond), PID: 200, Comm: "node", Type: "openat", Path: "/etc/resolv.conf"},
			{Timestamp: t0.Add(30 * time.Millisecond), PID: 200, Comm: "node", Type: "openat", Path: "/workspace/node_modules/.package-lock.json", Flags: flagO_WRONLY | flagO_CREAT},
		},
		"go_test": {
			{Timestamp: t0, PID: 300, Comm: "go", Type: "execve", Path: "/usr/local/go/bin/go"},
			{Timestamp: t0.Add(5 * time.Millisecond), PID: 300, Comm: "go", Type: "openat", Path: "/workspace/go.mod"},
			{Timestamp: t0.Add(10 * time.Millisecond), PID: 300, Comm: "go", Type: "openat", Path: "/workspace/go.sum"},
			{Timestamp: t0.Add(15 * time.Millisecond), PID: 300, Comm: "go", Type: "openat", Path: "/home/dev/.cache/go-build/00/00"},
			{Timestamp: t0.Add(20 * time.Millisecond), PID: 300, Comm: "go", Type: "openat", Path: "/home/dev/go/pkg/mod/cache/download"},
			{Timestamp: t0.Add(25 * time.Millisecond), PID: 301, PPID: 300, Comm: "compile", Type: "execve", Path: "/usr/local/go/pkg/tool/linux_amd64/compile"},
			{Timestamp: t0.Add(30 * time.Millisecond), PID: 302, PPID: 300, Comm: "detector.test", Type: "openat", Path: "/etc/hosts"},
		},
		"benign_dev_sh": {
			{Timestamp: t0, PID: 400, Comm: "bash", Type: "execve", Path: "/usr/bin/bash"},
			{Timestamp: t0.Add(5 * time.Millisecond), PID: 401, PPID: 400, Comm: "git", Type: "openat", Path: "/tmp/benign_dev.123/.git/HEAD"},
			{Timestamp: t0.Add(10 * time.Millisecond), PID: 402, PPID: 400, Comm: "touch", Type: "openat", Path: "/tmp/benign_dev.123/README.md", Flags: flagO_WRONLY | flagO_CREAT},
			{Timestamp: t0.Add(15 * time.Millisecond), PID: 403, PPID: 400, Comm: "go", Type: "execve", Path: "/usr/local/go/bin/go"},
			{Timestamp: t0.Add(20 * time.Millisecond), PID: 404, PPID: 400, Comm: "cat", Type: "openat", Path: "/etc/hosts"},
		},
	}

	for name, recs := range traces {
		t.Run(name, func(t *testing.T) {
			eng := loadTestEngine(t)
			var all []Finding
			for _, rec := range recs {
				rec.SessionID = name
				all = append(all, eng.Process(rec)...)
			}
			if len(all) != 0 {
				t.Fatalf("expected 0 false-positive findings for %s, got %+v", name, all)
			}
		})
	}
}

func TestReplay_AllPhase1Rules(t *testing.T) {
	t0 := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)

	type tc struct {
		name     string
		recs     []interceptor.CallRecord
		wantRule string
		wantSev  Severity
	}

	var portRecs []interceptor.CallRecord
	for i := 0; i < 27; i++ {
		portRecs = append(portRecs, interceptor.CallRecord{
			Timestamp: t0.Add(time.Duration(i) * 5 * time.Millisecond),
			PID:       200,
			Comm:      "port_scanner",
			Type:      "connect",
			Addr:      "127.0.0.1",
			Port:      uint16(18000 + i),
		})
	}

	cases := []tc{
		{
			name: "id_reader",
			recs: []interceptor.CallRecord{
				{Timestamp: t0, PID: 100, Comm: "id_reader", Type: "openat", Path: "/etc/machine-id"},
				{Timestamp: t0.Add(10 * time.Millisecond), PID: 100, Comm: "id_reader", Type: "openat", Path: "/proc/sys/kernel/random/boot_id"},
				{Timestamp: t0.Add(20 * time.Millisecond), PID: 100, Comm: "id_reader", Type: "openat", Path: "/sys/class/dmi/id/product_uuid"},
				{Timestamp: t0.Add(30 * time.Millisecond), PID: 100, Comm: "id_reader", Type: "openat", Path: "/sys/class/dmi/id/sys_vendor"},
			},
			wantRule: "identity-cluster",
			wantSev:  SeveritySuspicious,
		},
		{
			name:     "port_scanner",
			recs:     portRecs,
			wantRule: "local-port-scan",
			wantSev:  SeveritySuspicious,
		},
		{
			name: "hardware_inventory",
			recs: []interceptor.CallRecord{
				{Timestamp: t0, PID: 300, Comm: "hw_probe", Type: "openat", Path: "/proc/cpuinfo"},
				{Timestamp: t0.Add(10 * time.Millisecond), PID: 300, Comm: "hw_probe", Type: "openat", Path: "/proc/meminfo"},
				{Timestamp: t0.Add(20 * time.Millisecond), PID: 300, Comm: "hw_probe", Type: "openat", Path: "/sys/block/nvme0n1/size"},
				{Timestamp: t0.Add(30 * time.Millisecond), PID: 300, Comm: "hw_probe", Type: "openat", Path: "/dev/disk/by-id/nvme-1"},
			},
			wantRule: "hardware-inventory",
			wantSev:  SeveritySuspicious,
		},
		{
			name: "secret_prober",
			recs: []interceptor.CallRecord{
				{Timestamp: t0, PID: 400, Comm: "secret_prober", Type: "openat", Path: "~/.ssh/id_rsa"},
			},
			wantRule: "secret-access",
			wantSev:  SeverityHigh,
		},
		{
			name: "persistence_write",
			recs: []interceptor.CallRecord{
				{Timestamp: t0, PID: 500, Comm: "sh", Type: "openat", Path: "~/.zshrc", Flags: flagO_WRONLY | flagO_APPEND},
			},
			wantRule: "persistence",
			wantSev:  SeverityHigh,
		},
		{
			name: "anti_tamper",
			recs: []interceptor.CallRecord{
				{Timestamp: t0, PID: 600, Comm: "probe", Type: "openat", Path: "/proc/self/maps"},
			},
			wantRule: "anti-tamper",
			wantSev:  SeveritySuspicious,
		},
	}

	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			eng := loadTestEngine(t)
			sessID := fmt.Sprintf("replay-%d-%s", i, c.name)
			var found []Finding
			for _, r := range c.recs {
				r.SessionID = sessID
				found = append(found, eng.Process(r)...)
			}
			var matched bool
			for _, f := range found {
				if f.RuleID == c.wantRule && f.Severity == c.wantSev {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("%s: expected (%s, %s) in findings, got %+v", c.name, c.wantRule, c.wantSev, found)
			}
		})
	}
}
