//go:build !windows

package main

import "os"

// swapProgram puts the new file in the place of the program. The running
// process keeps the old file open until it ends.
func swapProgram(tmp, exe string) error { return os.Rename(tmp, exe) }
