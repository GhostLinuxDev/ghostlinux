// Package hosts holds the options every ghost command that acts on hosts
// takes, so that app.go can read them from the command line once and give
// them to each command.
package hosts

import "time"

// Options say which hosts a command acts on and how it talks to them.
type Options struct {
	// Host is the one host in ghost.json to act on, in place of every host
	// not marked manual. Empty means all of those.
	Host string
	// JSON asks for what the command reports as JSON.
	JSON bool
	// Verbose asks for each request to a node to be printed.
	Verbose bool
	// Timeout is how long the command waits for the nodes.
	Timeout time.Duration
}
