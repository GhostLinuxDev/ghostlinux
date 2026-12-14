// ghostgit serves bare repositories over git's smart HTTP protocol, by
// running the git helper that GoHost puts at /helpers/git. So far it only
// starts, checks that helper and answers its health check: the routes for
// repositories and the accounts are still to come.
package main

import (
	"log"

	"github.com/ghostlinuxdev/ghostlinux/apps/ghostgit/src/server"
)

func main() {
	srv, err := server.Setup()
	if err != nil {
		log.Fatal(err)
	}
	err = server.Run(srv)
	if err != nil {
		log.Fatal(err)
	}
}
