//go:build !linux

package monitor

import "fmt"

// Run is only supported on Linux (requires ptrace).
func Run(_ Config) error {
	return fmt.Errorf("monitor: ptrace is only supported on Linux")
}
