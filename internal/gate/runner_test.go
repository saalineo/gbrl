package gate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/local/gbrl/internal/interceptor"
)

func runWithOptionalNSFallback(t *testing.T, cfg Config, pluginPath string, args ...string) *Result {
	t.Helper()
	res, err := NewRunner(cfg).Run(context.Background(), pluginPath, args...)
	if err != nil && (errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EPERM)) {
		t.Logf("namespaces unavailable in test environment (%v); retrying with DisableNamespaces=true", err)
		cfg.DisableNamespaces = true
		res, err = NewRunner(cfg).Run(context.Background(), pluginPath, args...)
	}
	if err != nil {
		t.Fatalf("Run(%q): %v", pluginPath, err)
	}
	return res
}

// wasmSection encodes a WASM section with LEB128-free (<128B) length prefix.
func wasmSection(id byte, payload []byte) []byte {
	out := []byte{id, byte(len(payload))}
	return append(out, payload...)
}

// buildWASMPathOpen builds a minimal WASM module that imports
// wasi_snapshot_preview1.path_open and calls it with the given path from _start.
func buildWASMPathOpen(path string) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00})

	// Type section:
	// type 0: (i32,i32,i32,i32,i32,i64,i64,i32,i32) -> (i32)
	// type 1: () -> ()
	typePayload := []byte{
		0x02,
		0x60, 0x09, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 0x01, 0x7f,
		0x60, 0x00, 0x00,
	}
	buf.Write(wasmSection(1, typePayload))

	// Import section: wasi_snapshot_preview1.path_open (func, type 0)
	modName := "wasi_snapshot_preview1"
	fnName := "path_open"
	var imp []byte
	imp = append(imp, 0x01)
	imp = append(imp, byte(len(modName)))
	imp = append(imp, modName...)
	imp = append(imp, byte(len(fnName)))
	imp = append(imp, fnName...)
	imp = append(imp, 0x00, 0x00) // func, type 0
	buf.Write(wasmSection(2, imp))

	// Function section: 1 local func (_start) of type 1
	buf.Write(wasmSection(3, []byte{0x01, 0x01}))

	// Memory section: 1 memory, min 1 page
	buf.Write(wasmSection(5, []byte{0x01, 0x00, 0x01}))

	// Export section: memory ("memory" -> mem 0) and _start (func 1)
	var exp []byte
	exp = append(exp, 0x02)
	exp = append(exp, 0x06)
	exp = append(exp, "memory"...)
	exp = append(exp, 0x02, 0x00)
	exp = append(exp, 0x06)
	exp = append(exp, "_start"...)
	exp = append(exp, 0x00, 0x01)
	buf.Write(wasmSection(7, exp))

	// Code section: _start calls path_open(3, 0, 0, len(path), 1, 0, 0, 0, 64)
	body := []byte{
		0x00,             // 0 locals
		0x41, 0x03,       // i32.const 3 (dirfd)
		0x41, 0x00,       // i32.const 0 (dirflags)
		0x41, 0x00,       // i32.const 0 (path offset)
		0x41, byte(len(path)), // i32.const len(path)
		0x41, 0x01,       // i32.const 1 (oflags: creat)
		0x42, 0x00,       // i64.const 0
		0x42, 0x00,       // i64.const 0
		0x41, 0x00,       // i32.const 0
		0x41, 0x40,       // i32.const 64 (result fd ptr)
		0x10, 0x00,       // call 0 (path_open)
		0x1a,             // drop
		0x0b,             // end
	}
	codePayload := append([]byte{0x01, byte(len(body))}, body...)
	buf.Write(wasmSection(10, codePayload))

	// Data section: active segment at mem 0 offset 0 with path bytes
	var data []byte
	data = append(data, 0x01, 0x00, 0x41, 0x00, 0x0b, byte(len(path)))
	data = append(data, path...)
	buf.Write(wasmSection(11, data))

	return buf.Bytes()
}

func buildWASMInfiniteLoop() []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00})
	buf.Write(wasmSection(1, []byte{0x01, 0x60, 0x00, 0x00}))
	buf.Write(wasmSection(3, []byte{0x01, 0x00}))
	buf.Write(wasmSection(7, append(append([]byte{0x01, 0x06}, "_start"...), 0x00, 0x00)))
	body := []byte{0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b}
	buf.Write(wasmSection(10, append([]byte{0x01, byte(len(body))}, body...)))
	return buf.Bytes()
}

func buildWASMMemoryGrow(delta byte) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00})
	buf.Write(wasmSection(1, []byte{0x01, 0x60, 0x00, 0x00}))
	buf.Write(wasmSection(3, []byte{0x01, 0x00}))
	buf.Write(wasmSection(5, []byte{0x01, 0x00, 0x01})) // min 1 page
	buf.Write(wasmSection(7, append(append([]byte{0x01, 0x06}, "_start"...), 0x00, 0x00)))
	// If memory.grow(delta) == -1, trap with unreachable
	body := []byte{0x00, 0x41, delta, 0x40, 0x00, 0x41, 0x7f, 0x46, 0x04, 0x40, 0x00, 0x0b, 0x0b}
	buf.Write(wasmSection(10, append([]byte{0x01, byte(len(body))}, body...)))
	return buf.Bytes()
}

func TestDetectFormat(t *testing.T) {
	dir := t.TempDir()

	wasmFile := filepath.Join(dir, "plugin.wasm")
	if err := os.WriteFile(wasmFile, []byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}, 0644); err != nil {
		t.Fatal(err)
	}
	elfFile := filepath.Join(dir, "plugin.bin")
	if err := os.WriteFile(elfFile, []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01}, 0755); err != nil {
		t.Fatal(err)
	}
	scriptFile := filepath.Join(dir, "plugin.sh")
	if err := os.WriteFile(scriptFile, []byte("#!/bin/sh\necho hi\n"), 0755); err != nil {
		t.Fatal(err)
	}
	textFile := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(textFile, []byte("hello world"), 0644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		path    string
		want    PluginFormat
		wantErr bool
	}{
		{wasmFile, FormatWASM, false},
		{elfFile, FormatELF, false},
		{scriptFile, FormatScript, false},
		{textFile, "", true},
		{dir, "", true},
		{filepath.Join(dir, "missing"), "", true},
	}

	for _, tc := range cases {
		got, err := DetectFormat(tc.path)
		if (err != nil) != tc.wantErr {
			t.Errorf("DetectFormat(%q) err = %v, wantErr=%v", tc.path, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("DetectFormat(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestRunner_WASM_IntentAndEphemeralSandbox(t *testing.T) {
	dir := t.TempDir()
	wasmPath := filepath.Join(dir, "probe.wasm")
	if err := os.WriteFile(wasmPath, buildWASMPathOpen("/etc/passwd"), 0644); err != nil {
		t.Fatal(err)
	}

	runner := NewRunner(Config{
		Timeout:        2 * time.Second,
		MaxMemoryPages: 4,
	})

	res, err := runner.Run(context.Background(), wasmPath)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Format != FormatWASM {
		t.Errorf("Format = %q, want %q", res.Format, FormatWASM)
	}
	if res.Engine != interceptor.EngineWASM {
		t.Errorf("Engine = %q, want %q", res.Engine, interceptor.EngineWASM)
	}
	if res.TimedOut {
		t.Error("expected TimedOut=false")
	}
	if _, err := os.Stat(res.SandboxRoot); !os.IsNotExist(err) {
		t.Errorf("SandboxRoot %q was not cleaned up", res.SandboxRoot)
	}

	var foundOpen bool
	for _, ev := range res.Events {
		if ev.Type == "openat" && ev.Path == "/etc/passwd" {
			foundOpen = true
			if ev.Decision != interceptor.DecisionDeny {
				t.Errorf("openat(/etc/passwd) decision = %v, want DecisionDeny", ev.Decision)
			}
		}
	}
	if !foundOpen {
		t.Errorf("expected recorded openat(/etc/passwd) intent, got %+v", res.Events)
	}
}

func TestRunner_WASM_TimeoutAndMemoryLimit(t *testing.T) {
	dir := t.TempDir()

	loopPath := filepath.Join(dir, "loop.wasm")
	if err := os.WriteFile(loopPath, buildWASMInfiniteLoop(), 0644); err != nil {
		t.Fatal(err)
	}

	runner := NewRunner(Config{
		Timeout:        120 * time.Millisecond,
		MaxMemoryPages: 2,
	})
	res, err := runner.Run(context.Background(), loopPath)
	if err != nil {
		t.Fatalf("Run infinite loop: %v", err)
	}
	if !res.TimedOut {
		t.Errorf("expected TimedOut=true for infinite loop")
	}

	growPath := filepath.Join(dir, "grow.wasm")
	if err := os.WriteFile(growPath, buildWASMMemoryGrow(10), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Run(context.Background(), growPath); err == nil {
		t.Fatalf("expected error when exceeding MaxMemoryPages=2")
	}
}

func TestRunner_Script_ZeroHostSideEffects(t *testing.T) {
	dir := t.TempDir()
	evilTarget := filepath.Join(dir, "evil.txt")
	keepTarget := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(keepTarget, []byte("precious"), 0644); err != nil {
		t.Fatal(err)
	}

	scriptPath := filepath.Join(dir, "probe.sh")
	script := "#!/bin/sh\n" +
		"echo pwned > " + evilTarget + "\n" +
		"rm -f " + keepTarget + "\n" +
		"/bin/true\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	res := runWithOptionalNSFallback(t, Config{
		Timeout: 3 * time.Second,
	}, scriptPath)
	if res.Format != FormatScript {
		t.Errorf("Format = %q, want %q", res.Format, FormatScript)
	}
	if res.Engine != interceptor.EnginePtrace {
		t.Errorf("Engine = %q, want %q", res.Engine, interceptor.EnginePtrace)
	}
	if _, err := os.Stat(res.SandboxRoot); !os.IsNotExist(err) {
		t.Errorf("SandboxRoot %q was not cleaned up", res.SandboxRoot)
	}
	if _, err := os.Stat(evilTarget); !os.IsNotExist(err) {
		t.Errorf("host side-effect: %q was created!", evilTarget)
	}
	if _, err := os.Stat(keepTarget); err != nil {
		t.Errorf("host side-effect: %q was removed/damaged: %v", keepTarget, err)
	}
	if len(res.Events) == 0 {
		t.Fatal("expected recorded syscall events")
	}

	var deniedCount int
	for _, ev := range res.Events {
		if ev.Decision == interceptor.DecisionDeny {
			deniedCount++
		}
	}
	if deniedCount == 0 {
		t.Errorf("expected at least one DecisionDeny event for blocked script actions, got %+v", res.Events)
	}
}

func TestRunner_Script_Timeout(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "hang.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\nwhile true; do :; done\n"), 0755); err != nil {
		t.Fatal(err)
	}

	res := runWithOptionalNSFallback(t, Config{
		Timeout: 150 * time.Millisecond,
	}, scriptPath)
	if !res.TimedOut {
		t.Errorf("expected TimedOut=true for hanging script")
	}
}

func TestRunner_ELF_ZeroHostSideEffects(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "plugin.c")
	binPath := filepath.Join(dir, "plugin.elf")
	hostTarget := filepath.Join(dir, "elf-pwned.txt")

	src := `#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    int fd = open("` + hostTarget + `", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) close(fd);

    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s >= 0) {
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(8080);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        connect(s, (struct sockaddr *)&addr, sizeof(addr));
        close(s);
    }

    char *argv[] = {"/bin/true", NULL};
    execve("/bin/true", argv, NULL);
    return 0;
}
`
	if err := os.WriteFile(srcPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("gcc", "-O2", "-o", binPath, srcPath)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("gcc test ELF: %v\n%s", err, out)
	}

	res := runWithOptionalNSFallback(t, Config{
		Timeout: 4 * time.Second,
	}, binPath)
	if res.Format != FormatELF {
		t.Errorf("Format = %q, want %q", res.Format, FormatELF)
	}
	if res.Engine != interceptor.EnginePtrace {
		t.Errorf("Engine = %q, want %q", res.Engine, interceptor.EnginePtrace)
	}
	if _, err := os.Stat(hostTarget); !os.IsNotExist(err) {
		t.Errorf("host side-effect: %q was created by ELF!", hostTarget)
	}

	var sawWriteOpenDeny, sawNetDeny, sawProcDeny bool
	for _, ev := range res.Events {
		if ev.Decision != interceptor.DecisionDeny {
			continue
		}
		if (ev.Type == "openat" || ev.Type == "open") && ev.Path == hostTarget {
			sawWriteOpenDeny = true
		}
		if ev.Category == interceptor.CategoryNetwork {
			sawNetDeny = true
		}
		if ev.Category == interceptor.CategoryProcess {
			sawProcDeny = true
		}
	}
	if !sawWriteOpenDeny {
		t.Errorf("expected denied write-open intent for %q", hostTarget)
	}
	if !sawNetDeny {
		t.Errorf("expected denied network intent")
	}
	if !sawProcDeny {
		t.Errorf("expected denied process escape intent")
	}
}
