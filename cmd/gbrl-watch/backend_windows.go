//go:build windows

package main

import (
	"context"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/capture/etw"
	"github.com/local/gbrl/internal/policy"
)

func defaultBackend() capture.Backend {
	return etw.New()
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

func runPlatformDoctor(ctx context.Context, backend capture.Backend) (string, []DoctorCheck) {
	caps, err := backend.Preflight(ctx)
	var checks []DoctorCheck
	if err != nil {
		checks = append(checks, DoctorCheck{
			Name:   "etw_privileges",
			Status: "FAIL",
			Detail: err.Error(),
		})
	} else {
		checks = append(checks, DoctorCheck{
			Name:   "etw_privileges",
			Status: "PASS",
			Detail: "Administrator elevation verified (" + caps.String() + ")",
		})
	}

	checks = append(checks,
		DoctorCheck{
			Name:   "fs_coverage",
			Status: "WARN",
			Detail: "fs=partial (ETW kernel file events omit user-space cached reads without minifilter)",
		},
		DoctorCheck{
			Name:   "net_coverage",
			Status: "WARN",
			Detail: "net=partial (WFP proxy enforcement active; WMI/user-space reads and Registry IDs are non-fakeable)",
		},
	)
	return "windows", checks
}
