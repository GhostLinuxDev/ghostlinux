//go:build linux

// GoHost is PID 1 on a node.
package main

import "github.com/ghostlinuxdev/ghostlinux/gohost/src/app"

func main() {
	app.Run()
}
