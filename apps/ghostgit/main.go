// Command ghostgit serves bare repositories over smart HTTP via /helpers/git. Run
// ghostgit token <name> <rights> locally to print a token and its hashed
// secrets/app.env entry.
package main

import (
	"fmt"
	"log"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/apps/ghostgit/src/server"
	"github.com/ghostlinuxdev/ghostlinux/apps/ghostgit/src/tokens"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "token" {
		makeToken(os.Args[2:])
		return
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

// makeToken prints a new token and its config line.
func makeToken(args []string) {
	if len(args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: ghostgit token <name> <rights>, with rights such as 'push=*:admin' or 'read=website,tools:expires=2027-12-31'")
		os.Exit(2)
	}
	secret, line, err := tokens.New(args[0], args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	fmt.Printf("Add this line to secrets/app.env and run ghost deploy:\n\n%s\n\nGive this token to its user, once, privately. It is not stored anywhere:\n\n%s\n", line, secret)
}
