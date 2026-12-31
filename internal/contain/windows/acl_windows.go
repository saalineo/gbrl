//go:build windows

package windows

import (
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	netapi32       = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserAdd = netapi32.NewProc("NetUserAdd")

	procSetEntriesInAclW    = advapi32.NewProc("SetEntriesInAclW")
	procSetNamedSecurityInfo = advapi32.NewProc("SetNamedSecurityInfoW")
)

const (
	ufScript              = 0x0001
	ufDontExpirePasswd    = 0x10000
	userPrivUser          = 1
	nerrSuccess           = 0
	nerrUserExists        = 2224
	seFileObject          = 1
	daclSecurityInfo      = 0x00000004
	grantAccess           = 1
	denyAccess            = 3
	subContainersAndObjs  = 0x3
	trusteeIsSID          = 0
	trusteeIsUnknown      = 0
	genericAll            = 0x10000000
	fileGenericRead       = 0x00120089
	fileGenericWrite      = 0x00120116
)

type userInfo1 struct {
	Name        *uint16
	Password    *uint16
	PasswordAge uint32
	Priv        uint32
	HomeDir     *uint16
	Comment     *uint16
	Flags       uint32
	ScriptPath  *uint16
}

type trusteeW struct {
	MultipleTrustee          uintptr
	MultipleTrusteeOperation uint32
	TrusteeForm              uint32
	TrusteeType              uint32
	Name                     uintptr
}

type explicitAccessW struct {
	AccessPermissions uint32
	AccessMode        uint32
	Inheritance       uint32
	Trustee           trusteeW
}

// EnsureSandboxUser creates (or reuses) a low-privilege local Windows user
// account and returns its SID.
func EnsureSandboxUser(username, password string) (*windows.SID, error) {
	if username == "" {
		return nil, fmt.Errorf("acl: username is required")
	}
	uPtr, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return nil, err
	}
	pPtr, err := windows.UTF16PtrFromString(password)
	if err != nil {
		return nil, err
	}
	commentPtr, _ := windows.UTF16PtrFromString("gbrl isolated sandbox account")

	ui := userInfo1{
		Name:     uPtr,
		Password: pPtr,
		Priv:     userPrivUser,
		Comment:  commentPtr,
		Flags:    ufScript | ufDontExpirePasswd,
	}
	var paramErr uint32
	r1, _, _ := procNetUserAdd.Call(
		0,
		1,
		uintptr(unsafe.Pointer(&ui)),
		uintptr(unsafe.Pointer(&paramErr)),
	)
	if r1 != nerrSuccess && r1 != nerrUserExists {
		return nil, fmt.Errorf("acl: NetUserAdd(%q) failed: error %d", username, r1)
	}

	sid, _, _, err := windows.LookupSID("", username)
	if err != nil {
		return nil, fmt.Errorf("acl: LookupSID(%q): %w", username, err)
	}
	return sid, nil
}

// GrantWorkspaceACL grants full control on workspace to sid.
func GrantWorkspaceACL(workspace string, sid *windows.SID) error {
	return applyPathACL(workspace, sid, genericAll, grantAccess)
}

// DenyUserSecretsACL explicitly denies read/write access for sid on sensitive
// host user directories (%USERPROFILE%\.ssh, .aws, browser profiles).
func DenyUserSecretsACL(hostUserProfile string, sid *windows.SID) error {
	if hostUserProfile == "" {
		return nil
	}
	sensitive := []string{
		filepath.Join(hostUserProfile, ".ssh"),
		filepath.Join(hostUserProfile, ".aws"),
		filepath.Join(hostUserProfile, ".gnupg"),
		filepath.Join(hostUserProfile, "AppData", "Local", "Google", "Chrome"),
		filepath.Join(hostUserProfile, "AppData", "Local", "Microsoft", "Edge"),
		filepath.Join(hostUserProfile, "AppData", "Roaming", "Mozilla", "Firefox"),
	}
	for _, p := range sensitive {
		// Best-effort: skip directories that do not exist on host.
		_ = applyPathACL(p, sid, fileGenericRead|fileGenericWrite, denyAccess)
	}
	return nil
}

func applyPathACL(path string, sid *windows.SID, perms, mode uint32) error {
	if sid == nil {
		return fmt.Errorf("acl: nil SID")
	}
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}

	ea := explicitAccessW{
		AccessPermissions: perms,
		AccessMode:        mode,
		Inheritance:       subContainersAndObjs,
		Trustee: trusteeW{
			TrusteeForm: trusteeIsSID,
			TrusteeType: trusteeIsUnknown,
			Name:        uintptr(unsafe.Pointer(sid)),
		},
	}

	var newDACL uintptr
	r1, _, _ := procSetEntriesInAclW.Call(
		1,
		uintptr(unsafe.Pointer(&ea)),
		0,
		uintptr(unsafe.Pointer(&newDACL)),
	)
	if r1 != 0 {
		return fmt.Errorf("acl: SetEntriesInAclW(%q) failed: error %d", path, r1)
	}
	defer windows.LocalFree(windows.Handle(newDACL))

	r2, _, _ := procSetNamedSecurityInfo.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInfo,
		0,
		0,
		newDACL,
		0,
	)
	if r2 != 0 {
		return fmt.Errorf("acl: SetNamedSecurityInfoW(%q) failed: error %d", path, r2)
	}
	return nil
}
