package store

import (
	"regexp"
	"strings"
)

var (
	// Matches ANSI OSC sequences: ESC ] ... (BEL | ST)
	ansiOSCRe = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?`)
	// Matches ANSI CSI sequences: ESC [ ... <final byte>
	ansiCSIRe = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	// Matches remaining 2-byte ESC sequences.
	ansiEscRe = regexp.MustCompile(`\x1b[@-Z\\-_]`)
)

// EscapeTerminal strips ANSI/OSC escape sequences and ASCII control characters
// (including CR, LF, NUL, and DEL) from s so untrusted paths or hostnames
// cannot inject terminal control sequences or forge log lines.
func EscapeTerminal(s string) string {
	if s == "" {
		return ""
	}
	cleaned := ansiOSCRe.ReplaceAllString(s, "")
	cleaned = ansiCSIRe.ReplaceAllString(cleaned, "")
	cleaned = ansiEscRe.ReplaceAllString(cleaned, "")

	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
