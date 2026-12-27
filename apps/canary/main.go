package main

import (
	"log"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/canary/src/server"
)

// crashAfter tests crash handling. Set with -ldflags "-X main.crashAfter=3s".
var crashAfter string

// startDelay tests slow startup. Set with -ldflags "-X main.startDelay=30s".
var startDelay string

func main() {
	delay, err := time.ParseDuration(crashAfter)
	if err == nil {
		time.AfterFunc(delay, func() { log.Fatalf("test crash after %s", delay) })
	}
	wait, err := time.ParseDuration(startDelay)
	if err == nil {
		time.Sleep(wait)
	}
	srv, err := server.Setup()
	if err != nil {
		log.Fatal(err)
	}
	err = server.Run(srv)
	if err != nil {
		log.Fatal(err)
	}
}
