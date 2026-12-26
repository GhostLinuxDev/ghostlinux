// Package exit maps ghost errors to process exit codes for scripts.
package exit

import "errors"

const (
	// codeOK is success.
	codeOK = 0
	// codeError is any failure not given a code of its own.
	codeError = 1
	// CodeUsage marks invalid arguments or app config.
	CodeUsage = 2
	// CodeFailed covers local I/O and release validation failures.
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

// Code returns codeOK for nil, the first marked code in the chain or codeError.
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
