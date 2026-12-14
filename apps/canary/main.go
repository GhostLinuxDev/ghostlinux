package main

import (
	"log"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/canary/src/server"
)

// crashAfter makes a test release exit after a delay, to try GoHost's crash
// handling. Set it with -ldflags "-X main.crashAfter=3s".
var crashAfter string

// startDelay makes a test release wait before serving requests, to test a slow
// health check. Set it with -ldflags "-X main.startDelay=30s".
var startDelay string

func main() {
	delay, err := time.ParseDuration(crashAfter)
	if err == nil {
		time.AfterFunc(delay, func() { log.Fatalf("test crash after %s", delay) })
	}
	srv, err := server.Setup()
	if err != nil {
		log.Fatal(err)
	}
	wait, err := time.ParseDuration(startDelay)
	if err == nil {
		time.Sleep(wait)
	}
	err = server.Run(srv)
	if err != nil {
		log.Fatal(err)
	}
}
