//go:build linux

package linux

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// CheckStatus represents the outcome of a single host preflight check.
type CheckStatus string

const (
	CheckPass CheckStatus = "PASS"
	CheckWarn CheckStatus = "WARN"
	CheckFail CheckStatus = "FAIL"
)

// PreflightCheck describes a single host capability check.
type PreflightCheck struct {
	Name   string      `json:"name"`
	Status CheckStatus `json:"status"`
	Detail string      `json:"detail"`
}

// PreflightReport aggregates all Linux host preflight checks.
type PreflightReport struct {
	KernelVersion string           `json:"kernel_version"`
	Checks        []PreflightCheck `json:"checks"`
}

// RunPreflight inspects Linux kernel version, ptrace_scope, seccomp, Landlock
// ABI version, bwrap presence/non-setuid status, and AppArmor userns limits.
func RunPreflight() PreflightReport {
	var checks []PreflightCheck

	kv := readKernelVersion()
	if kv == "" {
		checks = append(checks, PreflightCheck{Name: "kernel_version", Status: CheckWarn, Detail: "unable to determine kernel version"})
	} else {
		checks = append(checks, PreflightCheck{Name: "kernel_version", Status: CheckPass, Detail: kv})
	}

	checks = append(checks, checkPtraceScope("/proc/sys/kernel/yama/ptrace_scope"))
	checks = append(checks, checkSeccompStatus("/proc/self/status"))
	checks = append(checks, checkLandlockABI())
	checks = append(checks, checkBwrap())
	checks = append(checks, checkAppArmorUserns("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"))

	return PreflightReport{
		KernelVersion: kv,
		Checks:        checks,
	}
}

func readKernelVersion() string {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		return strings.TrimRight(string(uts.Release[:]), "\x00")
	}
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func checkPtraceScope(path string) PreflightCheck {
	data, err := os.ReadFile(path)
	if err != nil {
		return PreflightCheck{Name: "ptrace_scope", Status: CheckPass, Detail: "yama not active (unrestricted child ptrace)"}
	}
	val := strings.TrimSpace(string(data))
	switch val {
	case "0", "1":
		return PreflightCheck{Name: "ptrace_scope", Status: CheckPass, Detail: fmt.Sprintf("yama ptrace_scope=%s (child ptrace allowed)", val)}
	default:
		return PreflightCheck{Name: "ptrace_scope", Status: CheckWarn, Detail: fmt.Sprintf("yama ptrace_scope=%s (may restrict ptrace)", val)}
	}
}

func checkSeccompStatus(statusPath string) PreflightCheck {
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return PreflightCheck{Name: "seccomp", Status: CheckWarn, Detail: fmt.Sprintf("read %s: %v", statusPath, err)}
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Seccomp:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "Seccomp:"))
			if val == "0" {
				return PreflightCheck{Name: "seccomp", Status: CheckPass, Detail: "Seccomp: 0 (no outer filter interfering)"}
			}
			return PreflightCheck{Name: "seccomp", Status: CheckWarn, Detail: fmt.Sprintf("Seccomp: %s (outer filter active)", val)}
		}
	}
	return PreflightCheck{Name: "seccomp", Status: CheckWarn, Detail: "Seccomp field not found in /proc/self/status"}
}

const landlockCreateRulesetVersion = 1 << 0

func checkLandlockABI() PreflightCheck {
	abi, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		0,
		0,
		uintptr(landlockCreateRulesetVersion),
	)
	if errno != 0 {
		if errno == unix.ENOSYS || errno == unix.EOPNOTSUPP {
			return PreflightCheck{Name: "landlock", Status: CheckWarn, Detail: fmt.Sprintf("Landlock unavailable (%v)", errno)}
		}
		return PreflightCheck{Name: "landlock", Status: CheckWarn, Detail: fmt.Sprintf("Landlock probe error (%v)", errno)}
	}
	// Ensure unused var warning never triggers; abi is the integer ABI version.
	_ = unsafe.Sizeof(abi)
	return PreflightCheck{Name: "landlock", Status: CheckPass, Detail: fmt.Sprintf("Landlock ABI v%d", int(abi))}
}

func checkBwrap() PreflightCheck {
	p, err := exec.LookPath("bwrap")
	if err != nil {
		return PreflightCheck{Name: "bwrap", Status: CheckWarn, Detail: "bwrap not found in PATH"}
	}
	return inspectBwrapPath(p)
}

func inspectBwrapPath(p string) PreflightCheck {
	info, err := os.Stat(p)
	if err != nil {
		return PreflightCheck{Name: "bwrap", Status: CheckFail, Detail: fmt.Sprintf("stat %s: %v", p, err)}
	}
	if info.Mode()&os.ModeSetuid != 0 {
		return PreflightCheck{Name: "bwrap", Status: CheckFail, Detail: fmt.Sprintf("%s has setuid bit set (unsafe)", p)}
	}
	return PreflightCheck{Name: "bwrap", Status: CheckPass, Detail: fmt.Sprintf("%s (non-setuid)", p)}
}

func checkAppArmorUserns(path string) PreflightCheck {
	data, err := os.ReadFile(path)
	if err != nil {
		return PreflightCheck{Name: "apparmor_userns", Status: CheckPass, Detail: "unprivileged userns not restricted by AppArmor"}
	}
	n, convErr := strconv.Atoi(strings.TrimSpace(string(data)))
	if convErr != nil {
		return PreflightCheck{Name: "apparmor_userns", Status: CheckWarn, Detail: fmt.Sprintf("unexpected value in %s", path)}
	}
	if n == 1 {
		return PreflightCheck{Name: "apparmor_userns", Status: CheckWarn, Detail: "apparmor_restrict_unprivileged_userns=1 (bwrap may require an AppArmor profile)"}
	}
	return PreflightCheck{Name: "apparmor_userns", Status: CheckPass, Detail: "apparmor_restrict_unprivileged_userns=0"}
}
