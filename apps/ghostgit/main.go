// ghostgit serves bare repositories over git's smart HTTP protocol, by
// running the git helper that GoHost puts at /helpers/git.
//
// On a laptop, ghostgit token <name> <rights> makes a token, such as
// ghostgit token <name> 'push=*:admin', and prints it with the line for
// secrets/app.env that holds its hash.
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
