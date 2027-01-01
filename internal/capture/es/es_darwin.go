//go:build darwin

package es

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
)

const defaultSocketName = "gbrl-es.sock"

// Capabilities returns the honest macOS Endpoint Security + Network Extension
// observability matrix, surfacing IOKit/sysctl blind spots.
func DarwinCapabilities() capture.Capabilities {
	return capture.Capabilities{
		"proc":        capture.SignalFull,
		"fs":          capture.SignalFull,
		"net":         capture.SignalPartial,
		"hardware_id": capture.SignalPartial,
		"sysctl":      capture.SignalBlind,
	}
}

// Backend implements capture.Backend using macOS Endpoint Security via
// the GBRLWatchES System Extension over an authenticated Unix domain socket.
type Backend struct {
	SocketPath string
	AuthCheck  AuthHandler
}

// New creates an Endpoint Security capture backend.
func New() *Backend {
	return &Backend{
		SocketPath: filepath.Join(os.TempDir(), defaultSocketName),
	}
}

// Preflight checks macOS Endpoint Security readiness and reports capability
// coverage, including Partial/Blind signals for IOKit (IOPlatformUUID) and sysctl.
func (b *Backend) Preflight(_ context.Context) (capture.Capabilities, error) {
	caps := DarwinCapabilities()
	if os.Geteuid() != 0 {
		return caps, fmt.Errorf("es: root privileges or approved System Extension required (run as root or check System Settings -> Privacy & Security -> System Extensions)")
	}
	return caps, nil
}

// Start launches spec.Command and listens on the authenticated Unix socket
// for Endpoint Security events from GBRLWatchES.
func (b *Backend) Start(ctx context.Context, spec capture.LaunchSpec) (capture.Session, error) {
	if spec.Command == "" {
		return nil, fmt.Errorf("es: empty launch command")
	}
	sockPath := b.SocketPath
	if sockPath == "" {
		sockPath = filepath.Join(os.TempDir(), defaultSocketName)
	}
	_ = os.Remove(sockPath)

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("es: listen %q: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("es: chmod socket: %w", err)
	}

	cmd := exec.CommandContext(ctx, spec.Command, spec.Args...)
	cmd.Dir = spec.WorkDir
	cmd.Env = spec.Env
	cmd.Stdin = spec.Stdin
	cmd.Stdout = spec.Stdout
	cmd.Stderr = spec.Stderr

	if err := cmd.Start(); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("es: start %q: %w", spec.Command, err)
	}

	rootPID := int32(cmd.Process.Pid)
	tracker := NewProcessTracker(rootPID, 0)
	expectedUID := uint32(os.Geteuid())

	sess := &esSession{
		cmd:      cmd,
		ln:       ln,
		sockPath: sockPath,
		tracker:  tracker,
		events:   make(chan interceptor.CallRecord, 1024),
		done:     make(chan struct{}),
	}

	go sess.acceptLoop(expectedUID, b.AuthCheck)
	go sess.waitTarget()
	return sess, nil
}

type esSession struct {
	cmd      *exec.Cmd
	ln       *net.UnixListener
	sockPath string
	tracker  *ProcessTracker
	events   chan interceptor.CallRecord
	lost     atomic.Uint64
	stopOnce sync.Once
	done     chan struct{}
}

func (s *esSession) Events() <-chan interceptor.CallRecord { return s.events }
func (s *esSession) Lost() uint64                         { return s.lost.Load() }

func (s *esSession) Stop(_ context.Context) error {
	s.stopOnce.Do(func() {
		if s.cmd != nil && s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
		if s.ln != nil {
			_ = s.ln.Close()
		}
		_ = os.Remove(s.sockPath)
		close(s.done)
	})
	return nil
}

func (s *esSession) waitTarget() {
	if s.cmd != nil {
		_ = s.cmd.Wait()
	}
	// Allow a brief drain window for final ES events before closing.
	select {
	case <-time.After(150 * time.Millisecond):
	case <-s.done:
	}
	_ = s.Stop(context.Background())
	close(s.events)
}

func (s *esSession) acceptLoop(expectedUID uint32, onAuth AuthHandler) {
	for {
		conn, err := s.ln.AcceptUnix()
		if err != nil {
			return
		}
		go func(c *net.UnixConn) {
			defer c.Close()
			_ = ServeConn(
				c,
				func(uc *net.UnixConn) (PeerCred, error) {
					return VerifyPeer(uc, expectedUID)
				},
				func(ev RawEvent) {
					rec, ok := DecodeRawEvent(ev, s.tracker)
					if !ok {
						return
					}
					select {
					case s.events <- rec:
					default:
						s.lost.Add(1)
					}
				},
				onAuth,
			)
		}(conn)
	}
}
