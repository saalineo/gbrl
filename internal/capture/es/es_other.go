//go:build !darwin

package es

import (
	"context"
	"fmt"

	"github.com/local/gbrl/internal/capture"
)

// DarwinCapabilities returns the macOS Endpoint Security capability matrix.
func DarwinCapabilities() capture.Capabilities {
	return capture.Capabilities{
		"proc":        capture.SignalFull,
		"fs":          capture.SignalFull,
		"net":         capture.SignalPartial,
		"hardware_id": capture.SignalPartial,
		"sysctl":      capture.SignalBlind,
	}
}

// Backend is a stub on non-macOS platforms.
type Backend struct {
	SocketPath string
	AuthCheck  AuthHandler
}

// New creates an Endpoint Security capture backend stub.
func New() *Backend {
	return &Backend{}
}

// Preflight returns an unsupported error on non-macOS platforms.
func (b *Backend) Preflight(_ context.Context) (capture.Capabilities, error) {
	return DarwinCapabilities(), fmt.Errorf("es: Endpoint Security is only supported on macOS")
}

// Start returns an unsupported error on non-macOS platforms.
func (b *Backend) Start(_ context.Context, _ capture.LaunchSpec) (capture.Session, error) {
	return nil, fmt.Errorf("es: Endpoint Security is only supported on macOS")
}
