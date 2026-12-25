package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/local/gbrl/internal/executor"
	"github.com/local/gbrl/internal/heuristic"
	"github.com/local/gbrl/internal/interceptor"
	"github.com/local/gbrl/internal/launcher"
	"github.com/local/gbrl/internal/monitor"
	"github.com/local/gbrl/internal/policy"
	"github.com/local/gbrl/internal/telemetry"
)

const (
	defaultTimeout        = 5 * time.Second
	defaultMaxMemoryPages = uint32(256) // 16 MiB
)

var (
	wasmMagic    = []byte{0x00, 'a', 's', 'm'}
	elfMagic     = []byte{0x7f, 'E', 'L', 'F'}
	shebangMagic = []byte{'#', '!'}
)

// PluginFormat identifies the detected binary or script format of a plugin.
type PluginFormat string

const (
	FormatWASM   PluginFormat = "wasm"
	FormatELF    PluginFormat = "elf"
	FormatScript PluginFormat = "script"
)

// Config configures a Runner instance.
type Config struct {
	// Timeout bounds the execution duration of each probe run.
	// Defaults to 5s when <= 0.
	Timeout time.Duration

	// MaxMemoryPages caps WASM linear memory in 64 KiB pages.
	// Defaults to 256 (16 MiB) when 0.
	MaxMemoryPages uint32

	// Policy optionally overrides the default zero-side-effect probe policy.
	Policy *policy.Policy

	// Collector optionally captures normalized CallRecord events.
	// When nil, a new telemetry.RecordingCollector is created per Run.
	Collector *telemetry.RecordingCollector

	// Logger receives monitor diagnostics during native probe runs.
	// Defaults to a discard logger when nil.
	Logger *log.Logger

	// DisableNamespaces skips Linux namespace unsharing (mount/net/pid) for
	// restricted environments where clone(CLONE_NEW*) is blocked.
	DisableNamespaces bool
}

// Result summarizes the outcome and recorded intent of a probe run.
type Result struct {
	PluginPath       string
	SHA256           string
	Format           PluginFormat
	Engine           interceptor.EngineType
	GuestPID         int32
	ExitCode         uint32
	TimedOut         bool
	StartupDuration  time.Duration
	Duration         time.Duration
	Events           []interceptor.CallRecord
	SandboxRoot      string
	WASMMemory       []byte
	NativeMemoryDump []byte
}

// Runner auto-detects plugin formats and executes them in an ephemeral,
// zero-side-effect sandbox while recording behavioral intent.
type Runner struct {
	cfg Config
}

// NewRunner creates a unified probe Runner with sensible defaults.
func NewRunner(cfg Config) *Runner {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.MaxMemoryPages == 0 {
		cfg.MaxMemoryPages = defaultMaxMemoryPages
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(io.Discard, "", 0)
	}
	return &Runner{cfg: cfg}
}

// DetectFormat inspects the magic bytes of path to determine whether it is a
// WebAssembly module, an ELF binary, or a shebang script.
func DetectFormat(path string) (PluginFormat, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("gate: stat %q: %w", path, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("gate: %q is a directory", path)
	}

	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("gate: open %q: %w", path, err)
	}
	defer f.Close()

	var hdr [4]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", fmt.Errorf("gate: read header %q: %w", path, err)
	}

	head := hdr[:n]
	switch {
	case bytes.HasPrefix(head, wasmMagic):
		return FormatWASM, nil
	case bytes.HasPrefix(head, elfMagic):
		return FormatELF, nil
	case bytes.HasPrefix(head, shebangMagic):
		return FormatScript, nil
	default:
		return "", fmt.Errorf("gate: unsupported plugin format for %q", path)
	}
}

// DefaultProbePolicy returns a policy that denies destructive writes, network
// egress, and subprocess escapes without killing the probe, so all attempted
// intents are recorded.
func DefaultProbePolicy() (*policy.Policy, error) {
	pol, err := policy.Load("")
	if err != nil {
		return nil, err
	}

	pol.SetDenyWriteOpens(true)

	denyList := []string{
		// Destructive filesystem operations
		"SYS_UNLINK",
		"SYS_UNLINKAT",
		"SYS_RMDIR",
		"SYS_MKDIR",
		"SYS_MKDIRAT",
		"SYS_CREAT",
		"SYS_LINK",
		"SYS_SYMLINK",
		"SYS_CHMOD",
		"SYS_FCHMOD",
		"SYS_CHOWN",
		"SYS_FCHOWN",
		"SYS_LCHOWN",
		"SYS_RENAME",
		"SYS_RENAMEAT",
		"SYS_RENAMEAT2",
		"SYS_TRUNCATE",
		"SYS_FTRUNCATE",
		"SYS_PWRITE64",
		// Network egress
		"SYS_SOCKET",
		"SYS_CONNECT",
		"SYS_SENDTO",
		"SYS_SENDMSG",
		"SYS_BIND",
		"SYS_LISTEN",
		// Subprocess / tracer escapes
		"SYS_EXECVE",
		"SYS_EXECVEAT",
		"SYS_CLONE",
		"SYS_CLONE3",
		"SYS_FORK",
		"SYS_VFORK",
		"SYS_PTRACE",
	}
	for _, name := range denyList {
		pol.AddDenySyscall(name)
	}
	return pol, nil
}

// Run inspects pluginPath, selects the appropriate sandbox engine, executes the
// probe with zero host side-effects, and returns the recorded behavioral events.
func (r *Runner) Run(ctx context.Context, pluginPath string, args ...string) (*Result, error) {
	format, err := DetectFormat(pluginPath)
	if err != nil {
		return nil, err
	}

	col := r.cfg.Collector
	if col == nil {
		col = telemetry.NewRecordingCollector(0)
	}

	runCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()

	hashHex, _ := fileSHA256(pluginPath)

	var (
		res *Result
	)
	switch format {
	case FormatWASM:
		res, err = r.runWASM(runCtx, pluginPath, args, col)
	case FormatELF, FormatScript:
		res, err = r.runNative(runCtx, format, pluginPath, args, col)
	default:
		return nil, fmt.Errorf("gate: unhandled plugin format %q", format)
	}
	if res != nil {
		res.PluginPath = pluginPath
		res.SHA256 = hashHex
	}
	return res, err
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (r *Runner) runWASM(
	ctx context.Context,
	pluginPath string,
	args []string,
	col *telemetry.RecordingCollector,
) (*Result, error) {
	startupStart := time.Now()
	wasmBytes, err := os.ReadFile(pluginPath)
	if err != nil {
		return nil, fmt.Errorf("gate: read wasm %q: %w", pluginPath, err)
	}

	sandboxRoot, err := os.MkdirTemp("", "gbrl-gate-wasm-*")
	if err != nil {
		return nil, fmt.Errorf("gate: create wasm sandbox root: %w", err)
	}
	_ = os.Chmod(sandboxRoot, 0500)
	defer func() {
		_ = os.Chmod(sandboxRoot, 0700)
		_ = os.RemoveAll(sandboxRoot)
	}()

	pol := r.cfg.Policy
	if pol == nil {
		pol, err = DefaultProbePolicy()
		if err != nil {
			return nil, fmt.Errorf("gate: default probe policy: %w", err)
		}
		// Deny all WASI path_open calls by default during probe runs while
		// still recording the target path in telemetry.
		pol.AddDenySyscall("SYS_OPENAT")
	}

	ri := executor.NewRecordingInterceptor(pol, nil, col, false)
	exec := executor.New()

	guestArgs := append([]string{filepath.Base(pluginPath)}, args...)
	if err := exec.Load(ctx, executor.GuestConfig{
		WASMBytes:      wasmBytes,
		Args:           guestArgs,
		SandboxRoot:    sandboxRoot,
		MaxMemoryPages: r.cfg.MaxMemoryPages,
		Interceptor:    ri,
	}); err != nil {
		_ = exec.Terminate(0)
		return nil, fmt.Errorf("gate: load wasm %q: %w", pluginPath, err)
	}
	defer exec.Terminate(0)

	ri.PID = exec.PID()
	startupElapsed := time.Since(startupStart)

	start := time.Now()
	exitCode, runErr := exec.Run(ctx)
	elapsed := time.Since(start)
	wasmMem, _ := exec.ReadAllMemory()

	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	if runErr != nil && !timedOut {
		return &Result{
			Format:          FormatWASM,
			Engine:          interceptor.EngineWASM,
			GuestPID:        exec.PID(),
			ExitCode:        exitCode,
			StartupDuration: startupElapsed,
			Duration:        elapsed,
			Events:          col.Events(),
			SandboxRoot:     sandboxRoot,
			WASMMemory:      wasmMem,
		}, fmt.Errorf("gate: run wasm %q: %w", pluginPath, runErr)
	}

	return &Result{
		Format:          FormatWASM,
		Engine:          interceptor.EngineWASM,
		GuestPID:        exec.PID(),
		ExitCode:        exitCode,
		TimedOut:        timedOut,
		StartupDuration: startupElapsed,
		Duration:        elapsed,
		Events:          col.Events(),
		SandboxRoot:     sandboxRoot,
		WASMMemory:      wasmMem,
	}, nil
}

func (r *Runner) runNative(
	ctx context.Context,
	format PluginFormat,
	pluginPath string,
	args []string,
	col *telemetry.RecordingCollector,
) (*Result, error) {
	absPath, err := filepath.Abs(pluginPath)
	if err != nil {
		return nil, fmt.Errorf("gate: abs path %q: %w", pluginPath, err)
	}

	scratchDir, err := os.MkdirTemp("", "gbrl-gate-native-*")
	if err != nil {
		return nil, fmt.Errorf("gate: create native scratch dir: %w", err)
	}
	_ = os.Chmod(scratchDir, 0500)
	defer func() {
		_ = os.Chmod(scratchDir, 0700)
		_ = os.RemoveAll(scratchDir)
	}()

	pol := r.cfg.Policy
	if pol == nil {
		pol, err = DefaultProbePolicy()
		if err != nil {
			return nil, fmt.Errorf("gate: default probe policy: %w", err)
		}
	}

	entropyTracker := heuristic.NewEntropyTracker(
		pol.Heuristic.EntropyThreshold,
		pol.Heuristic.MaxHighEntropyWrites,
	)

	// ptrace requires the launching and monitoring OS thread to remain identical.
	type nativeOutcome struct {
		err             error
		pid             int
		timedOut        bool
		startupDuration time.Duration
		duration        time.Duration
	}
	dumpPath := filepath.Join(scratchDir, "memory.bin")
	outCh := make(chan nativeOutcome, 1)

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		startupStart := time.Now()
		pid, err := launcher.Start(launcher.Config{
			Args:           append([]string{absPath}, args...),
			WorkDir:        scratchDir,
			IsolateMount:   !r.cfg.DisableNamespaces,
			IsolateNetwork: !r.cfg.DisableNamespaces,
			IsolatePID:     !r.cfg.DisableNamespaces,
		})
		if err != nil {
			outCh <- nativeOutcome{err: fmt.Errorf("gate: launch %q: %w", pluginPath, err)}
			return
		}
		startupElapsed := time.Since(startupStart)

		var timedOut atomic.Bool
		done := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-ctx.Done():
				timedOut.Store(true)
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				_ = syscall.Kill(pid, syscall.SIGKILL)
			case <-done:
			}
		}()

		start := time.Now()
		monErr := monitor.Run(monitor.Config{
			PID:              pid,
			Pol:              pol,
			Collector:        col,
			Entropy:          entropyTracker,
			Logger:           r.cfg.Logger,
			DryRun:           false,
			ForensicDumpPath: dumpPath,
		})
		elapsed := time.Since(start)

		close(done)
		wg.Wait()

		outCh <- nativeOutcome{
			err:             monErr,
			pid:             pid,
			timedOut:        timedOut.Load() || errors.Is(ctx.Err(), context.DeadlineExceeded),
			startupDuration: startupElapsed,
			duration:        elapsed,
		}
	}()

	out := <-outCh
	if out.err != nil {
		return nil, fmt.Errorf("gate: monitor %q: %w", pluginPath, out.err)
	}

	nativeDump, _ := os.ReadFile(dumpPath)

	return &Result{
		Format:           format,
		Engine:           interceptor.EnginePtrace,
		GuestPID:         int32(out.pid),
		TimedOut:         out.timedOut,
		StartupDuration:  out.startupDuration,
		Duration:         out.duration,
		Events:           col.Events(),
		SandboxRoot:      scratchDir,
		NativeMemoryDump: nativeDump,
	}, nil
}
