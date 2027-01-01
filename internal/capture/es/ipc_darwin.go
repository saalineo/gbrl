//go:build darwin

package es

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// VerifyPeer authenticates a macOS Unix domain socket peer using
// LOCAL_PEERCRED (Xucred) and LOCAL_PEERPID.
func VerifyPeer(conn *net.UnixConn, expectedUID uint32) (PeerCred, error) {
	if conn == nil {
		return PeerCred{}, fmt.Errorf("%w: nil connection", ErrUnauthenticatedPeer)
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("%w: syscall conn: %v", ErrUnauthenticatedPeer, err)
	}

	var cred PeerCred
	var sockErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		xu, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			sockErr = fmt.Errorf("LOCAL_PEERCRED: %w", err)
			return
		}
		pid, err := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if err != nil {
			sockErr = fmt.Errorf("LOCAL_PEERPID: %w", err)
			return
		}
		var gid uint32
		if xu.Ngroups > 0 {
			gid = xu.Groups[0]
		}
		cred = PeerCred{
			UID: xu.Uid,
			GID: gid,
			PID: int32(pid),
		}
	}); ctrlErr != nil {
		return PeerCred{}, fmt.Errorf("%w: control: %v", ErrUnauthenticatedPeer, ctrlErr)
	}
	if sockErr != nil {
		return PeerCred{}, fmt.Errorf("%w: %v", ErrUnauthenticatedPeer, sockErr)
	}
	if err := AuthorizePeer(cred, expectedUID); err != nil {
		return PeerCred{}, err
	}
	return cred, nil
}
