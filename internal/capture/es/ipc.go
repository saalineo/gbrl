package es

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
)

// PeerCred holds the authenticated OS-level identity of a Unix-socket peer.
type PeerCred struct {
	UID uint32
	GID uint32
	PID int32
}

// ErrUnauthenticatedPeer is returned when a connecting IPC peer fails UID/PID verification.
var ErrUnauthenticatedPeer = errors.New("es ipc: unauthenticated peer")

// PeerVerifier validates an incoming Unix domain socket connection.
type PeerVerifier func(conn *net.UnixConn) (PeerCred, error)

// AuthHandler decides whether an AUTH_OPEN or AUTH_EXEC event should be allowed.
type AuthHandler func(ev RawEvent) bool

// AuthorizePeer checks whether cred is permitted to stream ES events.
// Only root (UID 0) or expectedUID is allowed; pid must be positive.
func AuthorizePeer(cred PeerCred, expectedUID uint32) error {
	if cred.PID <= 0 {
		return fmt.Errorf("%w: invalid peer pid %d", ErrUnauthenticatedPeer, cred.PID)
	}
	if cred.UID != 0 && cred.UID != expectedUID {
		return fmt.Errorf("%w: uid=%d (expected 0 or %d)", ErrUnauthenticatedPeer, cred.UID, expectedUID)
	}
	return nil
}

// ServeConn authenticates conn with verify, then reads newline-delimited JSON
// RawEvents and writes AuthResponse lines for AUTH_* events.
func ServeConn(conn *net.UnixConn, verify PeerVerifier, onEvent func(RawEvent), onAuth AuthHandler) error {
	if verify == nil {
		return fmt.Errorf("es ipc: nil peer verifier")
	}
	if _, err := verify(conn); err != nil {
		return err
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(conn)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev RawEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if onEvent != nil {
			onEvent(ev)
		}
		if ev.AuthID != 0 {
			allow := true
			if onAuth != nil {
				allow = onAuth(ev)
			}
			if err := enc.Encode(AuthResponse{AuthID: ev.AuthID, Allow: allow}); err != nil {
				return fmt.Errorf("es ipc: write auth response: %w", err)
			}
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("es ipc: read stream: %w", err)
	}
	return nil
}
