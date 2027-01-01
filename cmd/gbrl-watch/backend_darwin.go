//go:build darwin

package main

import (
	"context"
	"os"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/capture/es"
	containdarwin "github.com/local/gbrl/internal/contain/darwin"
	"github.com/local/gbrl/internal/policy"
)

func defaultBackend() capture.Backend {
	return es.New()
}

func prepareContainedLaunch(
	_ capture.Backend,
	profile policy.ContainmentProfile,
	workspace string,
	targetCmd string,
	targetArgs []string,
) (string, []string, func(), error) {
	if !profile.Containment {
		return targetCmd, targetArgs, func() {}, nil
	}
	home, _ := os.UserHomeDir()
	return containdarwin.PrepareLaunch(containdarwin.Config{
		Workspace:   workspace,
		SandboxUser: containdarwin.DefaultSandboxUser,
		HostHome:    home,
		AllowNet:    profile.Network != "deny",
	}, targetCmd, targetArgs)
}

func runPlatformDoctor(ctx context.Context, backend capture.Backend) (string, []DoctorCheck) {
	caps, err := backend.Preflight(ctx)
	var checks []DoctorCheck
	if err != nil {
		checks = append(checks, DoctorCheck{
			Name:   "endpoint_security",
			Status: "FAIL",
			Detail: err.Error(),
		})
	} else {
		checks = append(checks, DoctorCheck{
			Name:   "endpoint_security",
			Status: "PASS",
			Detail: "Endpoint Security preflight ok (" + caps.String() + ")",
		})
	}

	checks = append(checks,
		DoctorCheck{
			Name:   "net_coverage",
			Status: "WARN",
			Detail: "net=partial (NETransparentProxyProvider intercepts TCP/UDP and drops QUIC UDP/443; raw sockets outside proxy if uncontained)",
		},
		DoctorCheck{
			Name:   "hardware_id_coverage",
			Status: "WARN",
			Detail: "hardware_id=partial (IOKit IOPlatformUUID reads are only visible when invoked via CLI tools like ioreg/system_profiler)",
		},
		DoctorCheck{
			Name:   "sysctl_coverage",
			Status: "WARN",
			Detail: "sysctl=blind (in-process sysctl/sysctlbyname calls are not visible to Endpoint Security; use Linux VM mode for strict identity faking)",
		},
	)
	return "darwin", checks
}
