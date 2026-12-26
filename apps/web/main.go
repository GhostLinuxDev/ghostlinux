// Command web serves ghostlinux.dev: the project's home page, and the update
// files nodes fetch through updates.ghostlinux.dev, which GoHost redirects
// to ghostlinux.dev with its path.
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
