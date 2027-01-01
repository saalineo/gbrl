//go:build !linux

package launcher

import "fmt"

// Start is only supported on Linux (requires ptrace and Linux namespaces).
func Start(_ Config) (int, error) {
	return 0, fmt.Errorf("launcher: ptrace and namespaces are only supported on Linux")
}
