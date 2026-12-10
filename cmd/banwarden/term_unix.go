//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// readPassword reads one line from the terminal without showing it. The
// echo is turned off for that line only; Ctrl+C turns it back on before
// the program ends, so the terminal is never left without echo.
func readPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return "", errors.New("the password can only be typed in a terminal")
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ICANON | unix.ISIG | unix.ECHONL
	quiet.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &quiet); err != nil {
		return "", err
	}
	restore := func() { unix.IoctlSetTermios(fd, ioctlSetTermios, old) }

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		select {
		case <-stop:
			restore()
			fmt.Println()
			os.Exit(130)
		case <-done:
		}
	}()
	defer func() {
		signal.Stop(stop)
		close(done)
		restore()
	}()
	return readLine()
}
