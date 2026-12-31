//go:build !unix

package session

// KillProcessGroup is a no-op on non-Unix platforms (Windows uses Job Objects).
func KillProcessGroup(_ int) error {
	return nil
}
