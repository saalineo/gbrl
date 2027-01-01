//go:build !linux && !windows && !darwin

package main

import (
	"context"

	"github.com/local/gbrl/internal/capture"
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

func runPlatformDoctor(_ context.Context, _ capture.Backend) (string, []DoctorCheck) {
	return "", []DoctorCheck{
		{Name: "platform", Status: "WARN", Detail: "native capture backend not implemented on this OS"},
	}
}
