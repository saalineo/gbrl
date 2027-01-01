//go:build !linux || !amd64

package main

import (
	"fmt"
	"io"
)

func initCmd(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "gbrl-watch __init: linux/amd64 trampoline not used on this platform")
	return 1
}
