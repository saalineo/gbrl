//go:build linux && amd64

package main

import (
	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/capture/ptrace"
)

func defaultBackend() capture.Backend {
	return ptrace.New()
}
