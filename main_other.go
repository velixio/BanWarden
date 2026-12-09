//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("BanWarden only runs on Windows. Build it with: GOOS=windows GOARCH=amd64 go build")
}
