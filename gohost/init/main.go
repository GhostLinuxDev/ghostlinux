//go:build linux

// GoHost is PID 1 on a node.
package main

import "github.com/ghostlinuxdev/ghostlinux/gohost/init/src/app"

func main() {
	app.Run()
}
