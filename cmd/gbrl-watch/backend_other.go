//go:build !linux || !amd64

package main

import (
	"context"

	"github.com/local/gbrl/internal/capture"
	containlinux "github.com/local/gbrl/internal/contain/linux"
	"github.com/local/gbrl/internal/policy"
)

func defaultBackend() capture.Backend {
	return noopBackend{}
}

func prepareContainedLaunch(
	_ capture.Backend,
	_ policy.ContainmentProfile,
	_ string,
	targetCmd string,
	targetArgs []string,
) (string, []string, func(), error) {
	return targetCmd, targetArgs, func() {}, nil
}

func runDoctorSmokeTests(_ context.Context, _ capture.Backend) []containlinux.PreflightCheck {
	return nil
}
