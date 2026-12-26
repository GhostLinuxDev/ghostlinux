// Command web serves ghostlinux.dev and the update feed redirected from
// updates.ghostlinux.dev.
package main

import (
	"log"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/server"
	trusted "github.com/ghostlinuxdev/ghostlinux/keys"
)

func main() {
	srv, err := server.Setup(files, trusted.Operator, trusted.OperatorRoot)
	if err != nil {
		log.Fatal(err)
	}
	err = server.Run(srv)
	if err != nil {
		log.Fatal(err)
	}
}
