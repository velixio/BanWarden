//go:build !windows

package main

import "os"

// restrictFile makes a file readable and writable by its owner (root) only.
func restrictFile(path string) error { return os.Chmod(path, 0o600) }
