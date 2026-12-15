// Package exit gives ghost's errors the exit code the process ends with, so
// that a script can tell a mistake in how ghost was run from a node that
// could not be reached or did not answer in time.
package exit

import "errors"

// The exit codes ghost ends with. An error that carries none of these ends
// it with CodeError.
const (
	// CodeOK is success.
	CodeOK = 0
	// CodeError is any failure not given a code of its own.
	CodeError = 1
	// CodeUsage is a mistake in how ghost was run or in the app's config:
	// running it again unchanged fails again.
	CodeUsage = 2
	// CodeFailed is a failure on this machine, such as a key or file that
	// cannot be read or written, or a check that a release fails.
	CodeFailed = 3
	// CodeUnreachable is a node that could not be connected to.
	CodeUnreachable = 4
	// CodeTimeout is a node that did not finish in time.
	CodeTimeout = 5
)

// codeError is an error with the exit code it ends ghost with.
type codeError struct {
	code int
	err  error
}

func (e codeError) Error() string { return e.err.Error() }

func (e codeError) Unwrap() error { return e.err }

// Usage marks err as a mistake in how ghost was run or in the app's config.
func Usage(err error) error { return codeError{CodeUsage, err} }

// Failed marks err as a failure on this machine.
func Failed(err error) error { return codeError{CodeFailed, err} }

// Unreachable marks err as a node that could not be connected to.
func Unreachable(err error) error { return codeError{CodeUnreachable, err} }

// Timeout marks err as a node that did not finish in time.
func Timeout(err error) error { return codeError{CodeTimeout, err} }

// Code returns the exit code for err: CodeOK for nil, the code the first
// marked error in its chain carries, or CodeError for an error with none.
func Code(err error) int {
	if err == nil {
		return CodeOK
	}
	var marked codeError
	if errors.As(err, &marked) {
		return marked.code
	}
	return CodeError
}
