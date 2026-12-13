package main

import (
	"os"
	"os/exec"
	"syscall"
)

// swapProgram puts the new file in the place of the program. Windows does
// not let a running program be overwritten, but it can be renamed: the old
// one stays as banwarden.exe.old until the next update.
func swapProgram(tmp, exe string) error {
	old := exe + ".old"
	os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		return err
	}
	if err := os.Rename(tmp, exe); err != nil {
		os.Rename(old, exe) // back to what worked
		return err
	}
	return nil
}

// restartSelf restarts the service from inside it: a helper process that
// does not end with the service stops and starts it.
func restartSelf() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "update", "restart-service")
	const detachedProcess, newProcessGroup = 0x00000008, 0x00000200
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess | newProcessGroup}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
