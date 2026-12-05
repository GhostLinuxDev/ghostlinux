// Ghost sets up GoHost nodes and deploys releases to them.
package main

import (
	"os"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/app"
)

func main() {
	os.Exit(app.Run(os.Args[1:]))
}
