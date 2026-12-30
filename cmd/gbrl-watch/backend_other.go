//go:build !linux || !amd64

package main

import "github.com/local/gbrl/internal/capture"

func defaultBackend() capture.Backend {
	return noopBackend{}
}
