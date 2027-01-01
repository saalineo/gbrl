//go:build linux && amd64

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/capture/ptrace"
	containlinux "github.com/local/gbrl/internal/contain/linux"
	"github.com/local/gbrl/internal/policy"
)

func defaultBackend() capture.Backend {
	return ptrace.New()
}

// prepareContainedLaunch wraps targetCmd/targetArgs in gbrl-watch __init and
// bubblewrap when prof.Containment is true. Returns the wrapped command, args,
// and a cleanup function that removes temporary sandbox directories.
func prepareContainedLaunch(
	backend capture.Backend,
	prof policy.ContainmentProfile,
	workDir string,
	targetCmd string,
	targetArgs []string,
) (string, []string, func(), error) {
	noop := func() {}
	if _, isPtrace := backend.(*ptrace.Tracer); !isPtrace {
		return targetCmd, targetArgs, noop, nil
	}
	if targetCmd == "__init" {
		return targetCmd, targetArgs, noop, nil
	}

	selfExe, err := os.Executable()
	if err != nil {
		if prof.Containment {
			return "", nil, noop, fmt.Errorf("resolve self executable: %w", err)
		}
		return targetCmd, targetArgs, noop, nil
	}

	ws := workDir
	if ws == "" && prof.Containment {
		if wd, wdErr := os.Getwd(); wdErr == nil {
			ws = wd
		}
	}

	initArgs := []string{"__init"}
	if ws != "" {
		initArgs = append(initArgs, "-workdir", ws)
	}
	if prof.Containment {
		initArgs = append(initArgs, "-home", "/home/agent")
		if prof.Landlock {
			initArgs = append(initArgs, "-landlock", "-enforce")
		}
		if len(prof.AllowRO) > 0 {
			initArgs = append(initArgs, "-ro", strings.Join(prof.AllowRO, ","))
		}
		if len(prof.AllowRW) > 0 {
			initArgs = append(initArgs, "-rw", strings.Join(prof.AllowRW, ","))
		}
	}
	initArgs = append(initArgs, "--", targetCmd)
	initArgs = append(initArgs, targetArgs...)

	if !prof.Containment {
		return selfExe, initArgs, noop, nil
	}

	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		return "", nil, noop, fmt.Errorf("containment requires bwrap in PATH: %w", err)
	}

	layout, err := containlinux.PrepareSandboxLayout(prof.Name, "", nil)
	if err != nil {
		return "", nil, noop, fmt.Errorf("prepare sandbox layout: %w", err)
	}
	cleanup := func() { _ = layout.Cleanup() }

	resolvedTarget := targetCmd
	if !filepath.IsAbs(resolvedTarget) {
		if looked, lookErr := exec.LookPath(targetCmd); lookErr == nil {
			resolvedTarget = looked
		}
	}

	allowedEnv := make(map[string]string, len(prof.AllowEnv))
	for _, k := range prof.AllowEnv {
		if v, ok := os.LookupEnv(k); ok {
			allowedEnv[k] = v
		}
	}

	bwrapArgs, err := containlinux.BuildBwrapArgs(containlinux.BwrapConfig{
		Profile:              prof.Name,
		Workspace:            ws,
		Layout:               layout,
		AllowNet:             prof.Network == "allow",
		AllowPathsRO:         prof.AllowRO,
		AllowPathsRW:         prof.AllowRW,
		AllowedEnv:           allowedEnv,
		SelfExe:              selfExe,
		TargetExe:            resolvedTarget,
		MaskWorkspaceSecrets: prof.Containment && !prof.AllowWorkspaceSecrets,
	}, append([]string{selfExe}, initArgs...))
	if err != nil {
		cleanup()
		return "", nil, noop, err
	}

	return bwrapPath, bwrapArgs, cleanup, nil
}

func runPlatformDoctor(ctx context.Context, backend capture.Backend) (string, []DoctorCheck) {
	preflight := containlinux.RunPreflight()
	smoke := runDoctorSmokeTests(ctx, backend)
	all := make([]DoctorCheck, 0, len(preflight.Checks)+len(smoke))
	for _, c := range preflight.Checks {
		all = append(all, DoctorCheck{Name: c.Name, Status: string(c.Status), Detail: c.Detail})
	}
	for _, c := range smoke {
		all = append(all, DoctorCheck{Name: c.Name, Status: string(c.Status), Detail: c.Detail})
	}
	return preflight.KernelVersion, all
}

// runDoctorSmokeTests executes real traced ptrace, Landlock, seccomp, and
// bwrap loopback smoke checks.
func runDoctorSmokeTests(ctx context.Context, backend capture.Backend) []containlinux.PreflightCheck {
	var checks []containlinux.PreflightCheck

	// 1. Landlock ABI smoke check.
	if abi, err := containlinux.DetectLandlockABI(); err != nil {
		checks = append(checks, containlinux.PreflightCheck{
			Name:   "smoke_landlock",
			Status: containlinux.CheckWarn,
			Detail: fmt.Sprintf("Landlock unavailable: %v", err),
		})
	} else {
		checks = append(checks, containlinux.PreflightCheck{
			Name:   "smoke_landlock",
			Status: containlinux.CheckPass,
			Detail: fmt.Sprintf("Landlock ABI v%d active", abi),
		})
	}

	// 2. Seccomp filter compilation smoke check.
	traceFilter := containlinux.BuildTraceSeccompFilter()
	blockFilter := containlinux.BuildBlockSeccompFilter()
	checks = append(checks, containlinux.PreflightCheck{
		Name:   "smoke_seccomp",
		Status: containlinux.CheckPass,
		Detail: fmt.Sprintf("cBPF filters ready (trace=%d insns, block=%d insns)", len(traceFilter), len(blockFilter)),
	})

	// 3. Traced ptrace smoke check (runs /bin/true under backend).
	if trueBin, err := exec.LookPath("true"); err == nil {
		sess, startErr := backend.Start(ctx, capture.LaunchSpec{
			Command: trueBin,
			Env:     os.Environ(),
		})
		if startErr != nil {
			checks = append(checks, containlinux.PreflightCheck{
				Name:   "smoke_ptrace",
				Status: containlinux.CheckFail,
				Detail: fmt.Sprintf("traced start failed: %v", startErr),
			})
		} else {
			for range sess.Events() {
			}
			_ = sess.Stop(ctx)
			checks = append(checks, containlinux.PreflightCheck{
				Name:   "smoke_ptrace",
				Status: containlinux.CheckPass,
				Detail: fmt.Sprintf("traced /bin/true completed (lost=%d)", sess.Lost()),
			})
		}
	}

	// 4. bwrap --unshare-net loopback smoke check.
	if err := containlinux.VerifyBwrapLoopback(ctx); err != nil {
		status := containlinux.CheckFail
		if strings.Contains(err.Error(), "Function not implemented") ||
			strings.Contains(err.Error(), "Operation not permitted") {
			status = containlinux.CheckWarn
		}
		checks = append(checks, containlinux.PreflightCheck{
			Name:   "smoke_bwrap_net",
			Status: status,
			Detail: err.Error(),
		})
	} else {
		checks = append(checks, containlinux.PreflightCheck{
			Name:   "smoke_bwrap_net",
			Status: containlinux.CheckPass,
			Detail: "bwrap --unshare-net lo interface verified",
		})
	}

	return checks
}
