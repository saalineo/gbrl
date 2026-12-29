package interceptor

import (
	"regexp"
	"strings"
)

const redactedPlaceholder = "[REDACTED]"

var sensitiveArgKeys = []string{
	"token",
	"secret",
	"password",
	"passwd",
	"api_key",
	"apikey",
	"api-key",
	"auth",
	"credential",
	"bearer",
	"private_key",
	"private-key",
}

var (
	// Matches "Authorization: Bearer <tok>", "Authorization: Basic <tok>", or "Authorization: <tok>".
	authHeaderRe = regexp.MustCompile(`(?i)\b(authorization:\s*(?:(?:bearer|basic|token)\s+)?)([^\s"']+)`)
	// Matches standalone "Bearer <tok>" tokens.
	bearerTokenRe = regexp.MustCompile(`(?i)\b(bearer\s+)([^\s"']+)`)
	// Matches common API key / token prefixes.
	prefixedSecretRe = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9_]{8,}|AKIA[0-9A-Z]{16})\b`)
	// Matches inline --flag=val or KEY=VAL for sensitive keys inside arbitrary strings.
	inlineKVRe = regexp.MustCompile(`(?i)((?:--?[a-z0-9_-]*|[a-z0-9_]*)(?:token|secret|password|passwd|api_key|apikey|api-key|auth|credential|private_key|private-key)[a-z0-9_-]*=)([^\s"']+)`)
)

func isSensitiveKey(k string) bool {
	lower := strings.ToLower(strings.TrimLeft(k, "-"))
	for _, needle := range sensitiveArgKeys {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// RedactString deterministically replaces secret tokens, sensitive KEY=VALUE
// pairs, and Authorization/Bearer credentials in s with "[REDACTED]".
func RedactString(s string) string {
	if s == "" {
		return ""
	}
	out := authHeaderRe.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	out = bearerTokenRe.ReplaceAllString(out, "${1}"+redactedPlaceholder)
	out = inlineKVRe.ReplaceAllString(out, "${1}"+redactedPlaceholder)
	out = prefixedSecretRe.ReplaceAllString(out, redactedPlaceholder)
	return out
}

// RedactArgs returns a copy of args with values for secret-like flags,
// KEY=VALUE pairs, and embedded token patterns replaced by "[REDACTED]".
func RedactArgs(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	out := make([]string, len(args))
	redactNext := false
	for i, arg := range args {
		if redactNext {
			out[i] = redactedPlaceholder
			redactNext = false
			continue
		}
		if idx := strings.IndexByte(arg, '='); idx > 0 {
			key := arg[:idx]
			if isSensitiveKey(key) {
				out[i] = key + "=" + redactedPlaceholder
				continue
			}
		}
		if strings.HasPrefix(arg, "-") && isSensitiveKey(arg) {
			out[i] = arg
			redactNext = true
			continue
		}
		out[i] = RedactString(arg)
	}
	return out
}
