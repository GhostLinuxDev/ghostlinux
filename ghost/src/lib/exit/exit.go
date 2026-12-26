// Package exit gives ghost's errors the exit code the process ends with, so
// that a script can tell a mistake in how ghost was run from a node that
// could not be reached or did not answer in time.
package exit

import "errors"

// The exit codes ghost ends with. An error that carries none of these ends
// it with codeError.
const (
	// codeOK is success.
	codeOK = 0
	// codeError is any failure not given a code of its own.
	codeError = 1
	// CodeUsage is a mistake in how ghost was run or in the app's config:
	// running it again unchanged fails again.
	CodeUsage = 2
	// CodeFailed is a failure on this machine, such as a key or file that
	// cannot be read or written, or a check that a release fails.
	CodeFailed = 3
	// codeUnreachable is a node that could not be connected to.
	codeUnreachable = 4
	// codeTimeout is a node that did not finish in time.
	codeTimeout = 5
)

// marked is an error with the exit code it ends ghost with.
type marked struct {
	code int
	err  error
}

func (e marked) Error() string { return e.err.Error() }

func (e marked) Unwrap() error { return e.err }

// Usage marks err as a mistake in how ghost was run or in the app's config.
func Usage(err error) error { return marked{CodeUsage, err} }

// Failed marks a local failure, returning nil on success.
func Failed(err error) error {
	if err == nil {
		return nil
	}
	return marked{CodeFailed, err}
}

// Unreachable marks err as a node that could not be connected to.
func Unreachable(err error) error { return marked{codeUnreachable, err} }

// Timeout marks err as a node that did not finish in time.
func Timeout(err error) error { return marked{codeTimeout, err} }

// Code returns the exit code for err: codeOK for nil, the code the first
// marked error in its chain carries, or codeError for an error with none.
func Code(err error) int {
	if err == nil {
		return codeOK
	}
	var m marked
	if errors.As(err, &m) {
		return m.code
	}
	return codeError
}
