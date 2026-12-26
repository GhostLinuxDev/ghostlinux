//go:build linux

// Manager runs the node's management API and deployment policy.
package main

import "github.com/ghostlinuxdev/ghostlinux/gohost/manager/src/app"

func main() { app.Run() }
