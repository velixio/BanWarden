package main

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// readPassword reads one line from the console without showing it: the
// echo of the console is off for that line.
func readPassword() (string, error) {
	h := windows.Handle(os.Stdin.Fd())
	var old uint32
	if err := windows.GetConsoleMode(h, &old); err != nil {
		return "", errors.New("the password can only be typed in a console window")
	}
	quiet := old&^windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(h, quiet); err != nil {
		return "", err
	}
	defer func() {
		windows.SetConsoleMode(h, old)
		fmt.Println() // the Enter key was not shown either
	}()
	return readLine()
}
