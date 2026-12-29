package interceptor_test

import (
	"reflect"
	"testing"

	"github.com/local/gbrl/internal/interceptor"
)

func TestRedactString(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "empty",
			in:   "",
			want: "",
		},
		{
			name: "clean string unchanged",
			in:   "GET /v1/health 200 OK",
			want: "GET /v1/health 200 OK",
		},
		{
			name: "flag equals token",
			in:   "cmd --token=abc123xyz --verbose",
			want: "cmd --token=[REDACTED] --verbose",
		},
		{
			name: "flag equals api-key",
			in:   "cmd --api-key=mysecretkey",
			want: "cmd --api-key=[REDACTED]",
		},
		{
			name: "env KEY=VAL",
			in:   "OPENAI_API_KEY=sk-proj1234567890",
			want: "OPENAI_API_KEY=[REDACTED]",
		},
		{
			name: "authorization bearer header",
			in:   "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def",
			want: "Authorization: Bearer [REDACTED]",
		},
		{
			name: "authorization basic header",
			in:   "Authorization: Basic dXNlcjpwYXNz",
			want: "Authorization: Basic [REDACTED]",
		},
		{
			name: "sk prefix",
			in:   "key is sk-test1234567890abcdef",
			want: "key is [REDACTED]",
		},
		{
			name: "ghp prefix",
			in:   "https://ghp_1234567890abcdef@github.com/org/repo.git",
			want: "https://[REDACTED]@github.com/org/repo.git",
		},
		{
			name: "AKIA aws key",
			in:   "aws key AKIAIOSFODNN7EXAMPLE in log",
			want: "aws key [REDACTED] in log",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := interceptor.RedactString(tc.in); got != tc.want {
				t.Fatalf("RedactString(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRedactArgs_TableDriven(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "nil",
			in:   nil,
			want: nil,
		},
		{
			name: "flags and values",
			in:   []string{"cli", "--token", "tok_123", "--api-key", "k_999", "--mode", "fast"},
			want: []string{"cli", "--token", "[REDACTED]", "--api-key", "[REDACTED]", "--mode", "fast"},
		},
		{
			name: "flag=val and KEY=VAL",
			in:   []string{"env", "--token=abc", "AWS_SECRET_ACCESS_KEY=xyz", "PATH=/usr/bin"},
			want: []string{"env", "--token=[REDACTED]", "AWS_SECRET_ACCESS_KEY=[REDACTED]", "PATH=/usr/bin"},
		},
		{
			name: "bearer header and prefixed tokens in args",
			in: []string{
				"curl",
				"-H", "Authorization: Bearer my.jwt.token",
				"https://api.example.com?k=sk-live12345678",
			},
			want: []string{
				"curl",
				"-H", "Authorization: Bearer [REDACTED]",
				"https://api.example.com?k=[REDACTED]",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := interceptor.RedactArgs(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("RedactArgs(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}
