package main

import "golang.org/x/sys/unix"

func main() {
	_ = unix.Getpid()
}
