//go:build !linux

package ebpf

import (
	"context"
	"fmt"

	"github.com/local/gbrl/internal/capture"
)

// Backend is a stub on non-Linux platforms.
type Backend struct {
	CgroupRoot string
}

// New creates an eBPF capture backend stub.
func New() *Backend {
	return &Backend{}
}

// Preflight returns an unsupported error on non-Linux platforms.
func (b *Backend) Preflight(_ context.Context) (capture.Capabilities, error) {
	return capture.Capabilities{}, fmt.Errorf("ebpf: only supported on Linux")
}

// Start returns an unsupported error on non-Linux platforms.
func (b *Backend) Start(_ context.Context, _ capture.LaunchSpec) (capture.Session, error) {
	return nil, fmt.Errorf("ebpf: only supported on Linux")
}
