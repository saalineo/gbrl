//go:build !darwin

package es

import (
	"fmt"
	"net"
)

// VerifyPeer is only supported on macOS (LOCAL_PEERCRED / LOCAL_PEERPID).
func VerifyPeer(_ *net.UnixConn, _ uint32) (PeerCred, error) {
	return PeerCred{}, fmt.Errorf("%w: LOCAL_PEERCRED is only supported on macOS", ErrUnauthenticatedPeer)
}
