package detector

import (
	"path/filepath"
	"testing"

	"github.com/local/gbrl/internal/interceptor"
)

func TestClassifier_LinuxTaxonomy(t *testing.T) {
	rulesPath := filepath.Join("..", "..", "rules", "classes.yaml")
	clf, err := LoadClassifier(rulesPath)
	if err != nil {
		t.Fatalf("LoadClassifier(%q) error = %v", rulesPath, err)
	}

	tests := []struct {
		name string
		rec  interceptor.CallRecord
		want string
	}{
		{
			name: "machine-id",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/etc/machine-id"},
			want: "device_id",
		},
		{
			name: "tilde ssh private key",
			rec:  interceptor.CallRecord{Type: "openat", Path: "~/.ssh/id_rsa"},
			want: "credential",
		},
		{
			name: "home ssh private key",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/home/alice/.ssh/id_rsa"},
			want: "credential",
		},
		{
			name: "dmi product_uuid",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/sys/class/dmi/id/product_uuid"},
			want: "device_id",
		},
		{
			name: "etc hosts",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/etc/hosts"},
			want: "network_if",
		},
		{
			name: "mac address",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/sys/class/net/eth0/address"},
			want: "mac",
		},
		{
			name: "local ports",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/proc/net/tcp"},
			want: "local_ports",
		},
		{
			name: "hardware cpuinfo",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/proc/cpuinfo"},
			want: "hardware",
		},
		{
			name: "browser store",
			rec:  interceptor.CallRecord{Type: "openat", Path: "~/.config/google-chrome/Default/Login Data"},
			want: "browser_store",
		},
		{
			name: "persistence systemd",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/etc/systemd/system/evil.service"},
			want: "persistence",
		},
		{
			name: "anti_tamper proc status",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/proc/self/status"},
			want: "anti_tamper",
		},
		{
			name: "peripheral usb",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/dev/bus/usb/001/002"},
			want: "peripheral",
		},
		{
			name: "input_device",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/dev/input/event0"},
			want: "input_device",
		},
		{
			name: "locale",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/etc/localtime"},
			want: "locale",
		},
		{
			name: "macOS NetworkInterfaces.plist",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist"},
			want: "network_if",
		},
		{
			name: "macOS platform uuid plist",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/Library/Preferences/SystemConfiguration/com.apple.platform.uuid.plist"},
			want: "device_id",
		},
		{
			name: "macOS Keychain",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/Users/alice/Library/Keychains/login.keychain-db"},
			want: "credential",
		},
		{
			name: "macOS Chrome store",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/Users/alice/Library/Application Support/Google/Chrome/Default/Login Data"},
			want: "browser_store",
		},
		{
			name: "macOS zshrc persistence",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/Users/alice/.zshrc"},
			want: "persistence",
		},
		{
			name: "macOS LaunchAgents persistence",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/Users/alice/Library/LaunchAgents/com.evil.agent.plist"},
			want: "persistence",
		},
		{
			name: "unclassified path",
			rec:  interceptor.CallRecord{Type: "openat", Path: "/tmp/harmless.txt"},
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := clf.Classify(tc.rec); got != tc.want {
				t.Fatalf("Classify(%q) = %q, want %q", tc.rec.Path, got, tc.want)
			}
		})
	}
}
