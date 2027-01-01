//go:build !linux

package memory

import "fmt"

// ReadBytes is only supported on Linux (requires process_vm_readv).
func ReadBytes(_ int, _ uintptr, _ int) ([]byte, error) {
	return nil, fmt.Errorf("process_vm_readv is only supported on Linux")
}

// ReadString is only supported on Linux (requires process_vm_readv).
func ReadString(_ int, _ uintptr) (string, error) {
	return "", fmt.Errorf("process_vm_readv is only supported on Linux")
}
