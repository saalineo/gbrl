package store

import "testing"

func TestEscapeTerminal(t *testing.T) {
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
			name: "normal path unchanged",
			in:   "/home/user/project/main.go",
			want: "/home/user/project/main.go",
		},
		{
			name: "ANSI CSI color and cursor movement",
			in:   "/tmp/\x1b[31mevil\x1b[0m\x1b[2Jfile.txt",
			want: "/tmp/evilfile.txt",
		},
		{
			name: "OSC title injection with BEL",
			in:   "host\x1b]0;PWNED\x07.local",
			want: "host.local",
		},
		{
			name: "OSC hyperlink injection with ST",
			in:   "/tmp/\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\.txt",
			want: "/tmp/click.txt",
		},
		{
			name: "newline and carriage return log forging",
			in:   "foo.txt\r\nFAKE: ALLOW\x00\x7f",
			want: "foo.txtFAKE: ALLOW",
		},
		{
			name: "C1 control characters",
			in:   "bad\u0085\u009bname",
			want: "badname",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := EscapeTerminal(tc.in); got != tc.want {
				t.Fatalf("EscapeTerminal(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
