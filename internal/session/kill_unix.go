//go:build unix

package session

import "syscall"

// KillProcessGroup sends SIGKILL to the entire process group (-pgid) as a
// fail-closed supervisor cleanup primitive.
func KillProcessGroup(pgid int) error {
	if pgid <= 0 {
		return nil
	}
	return syscall.Kill(-pgid, syscall.SIGKILL)
}
