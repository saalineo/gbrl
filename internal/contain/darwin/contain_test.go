package darwin

import (
	"strings"
	"testing"
)

func TestBuildSeatbeltProfile(t *testing.T) {
	prof := BuildSeatbeltProfile(Config{
		Workspace: "/tmp/agent-ws",
		HostHome:  "/Users/alice",
		AllowNet:  false,
	})

	mustContain := []string{
		`(deny file-read* (subpath "/Library/Keychains"))`,
		`(deny file-read* (subpath "/Users/alice/.ssh"))`,
		`(deny file-read* (subpath "/Users/alice/.aws"))`,
		`(deny file-read* (subpath "/Users/alice/Library/Keychains"))`,
		`(deny file-write*)`,
		`(allow file-write* (subpath "/tmp/agent-ws"))`,
		`(deny network-outbound (remote ip))`,
	}
	for _, want := range mustContain {
		if !strings.Contains(prof, want) {
			t.Errorf("Seatbelt profile missing %q\nProfile:\n%s", want, prof)
		}
	}
}
