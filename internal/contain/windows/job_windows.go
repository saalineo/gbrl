//go:build windows

// Package windows provides Windows Job Object, low-privilege account ACLs,
// and Windows Filtering Platform (WFP) containment primitives.
package windows

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32                  = windows.NewLazySystemDLL("advapi32.dll")
	procCreateProcessWithLogon = advapi32.NewProc("CreateProcessWithLogonW")
)

const (
	logonWithProfile = 0x00000001
	createSuspended  = 0x00000004
	createUnicodeEnv = 0x00000400
)

// JobObject wraps a Windows Job Object configured with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so the entire process tree terminates
// immediately when the supervisor exits or closes the handle.
type JobObject struct {
	handle windows.Handle
}

// NewKillOnCloseJob creates a Windows Job Object that kills all assigned
// processes on close.
func NewKillOnCloseJob() (*JobObject, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("job: CreateJobObject: %w", err)
	}

	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE

	if _, err := windows.SetInformationJobObject(
		h,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("job: SetInformationJobObject: %w", err)
	}
	return &JobObject{handle: h}, nil
}

// AssignProcess assigns an open process handle to the Job Object.
func (j *JobObject) AssignProcess(proc windows.Handle) error {
	if j == nil || j.handle == 0 {
		return fmt.Errorf("job: uninitialized job object")
	}
	if err := windows.AssignProcessToJobObject(j.handle, proc); err != nil {
		return fmt.Errorf("job: AssignProcessToJobObject: %w", err)
	}
	return nil
}

// Close closes the Job Object handle, triggering termination of all assigned
// processes in the tree.
func (j *JobObject) Close() error {
	if j == nil || j.handle == 0 {
		return nil
	}
	h := j.handle
	j.handle = 0
	return windows.CloseHandle(h)
}

// LaunchSpec configures process creation under a low-privilege account and Job Object.
type LaunchSpec struct {
	CommandLine string
	WorkDir     string
	Env         []string
	Username    string
	Domain      string
	Password    string
}

// LaunchProcess starts CommandLine (suspended), assigns it to job, and resumes
// it. When Username is set, CreateProcessWithLogonW is used.
func LaunchProcess(job *JobObject, spec LaunchSpec) (windows.ProcessInformation, error) {
	var pi windows.ProcessInformation
	if spec.CommandLine == "" {
		return pi, fmt.Errorf("job: CommandLine is required")
	}

	cmdUTF16, err := windows.UTF16PtrFromString(spec.CommandLine)
	if err != nil {
		return pi, err
	}
	var dirPtr *uint16
	if spec.WorkDir != "" {
		dirPtr, err = windows.UTF16PtrFromString(spec.WorkDir)
		if err != nil {
			return pi, err
		}
	}

	var envBlock *uint16
	if len(spec.Env) > 0 {
		joined := strings.Join(spec.Env, "\x00") + "\x00\x00"
		u16, uErr := windows.UTF16FromString(joined)
		if uErr == nil && len(u16) > 0 {
			envBlock = &u16[0]
		}
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))

	if spec.Username != "" {
		userPtr, _ := windows.UTF16PtrFromString(spec.Username)
		dom := spec.Domain
		if dom == "" {
			dom = "."
		}
		domPtr, _ := windows.UTF16PtrFromString(dom)
		passPtr, _ := windows.UTF16PtrFromString(spec.Password)

		flags := uint32(createSuspended | createUnicodeEnv)
		r1, _, callErr := procCreateProcessWithLogon.Call(
			uintptr(unsafe.Pointer(userPtr)),
			uintptr(unsafe.Pointer(domPtr)),
			uintptr(unsafe.Pointer(passPtr)),
			logonWithProfile,
			0,
			uintptr(unsafe.Pointer(cmdUTF16)),
			uintptr(flags),
			uintptr(unsafe.Pointer(envBlock)),
			uintptr(unsafe.Pointer(dirPtr)),
			uintptr(unsafe.Pointer(&si)),
			uintptr(unsafe.Pointer(&pi)),
		)
		if r1 == 0 {
			return pi, fmt.Errorf("job: CreateProcessWithLogonW: %w", callErr)
		}
	} else {
		flags := uint32(createSuspended | createUnicodeEnv)
		if err := windows.CreateProcess(
			nil,
			cmdUTF16,
			nil,
			nil,
			false,
			flags,
			envBlock,
			dirPtr,
			&si,
			&pi,
		); err != nil {
			return pi, fmt.Errorf("job: CreateProcess: %w", err)
		}
	}

	if job != nil {
		if err := job.AssignProcess(pi.Process); err != nil {
			_ = windows.TerminateProcess(pi.Process, 1)
			_ = windows.CloseHandle(pi.Thread)
			_ = windows.CloseHandle(pi.Process)
			return windows.ProcessInformation{}, err
		}
	}

	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return windows.ProcessInformation{}, fmt.Errorf("job: ResumeThread: %w", err)
	}
	return pi, nil
}
