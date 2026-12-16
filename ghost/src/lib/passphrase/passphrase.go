// Package passphrase keeps ghost's private keys encrypted with a passphrase,
// and asks for the passphrase on the terminal or takes it from the
// environment.
package passphrase

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unsafe"
)

// A Key names a key that ghost keeps encrypted with a passphrase.
type Key struct {
	// Name completes "passphrase for the ...".
	Name string
	// Variable supplies the passphrase when no one is there to type it, as
	// in make check-deploy. Other programs run by the same user can read a
	// process's environment, so prefer the prompt.
	Variable string
	// Made says the key is one ghost is making, so Variable gives the
	// passphrase to seal it with, which is not asked for twice.
	Made bool
}

// ErrNoTerminal means there is nowhere to ask for a passphrase.
var ErrNoTerminal = errors.New("there is no terminal to ask for a passphrase on")

// Ask is how ghost asks for a passphrase. Tests replace it.
var Ask = prompt

// current returns the key's passphrase, from the environment or by asking.
func (k Key) current() (string, error) {
	if value := os.Getenv(k.Variable); value != "" {
		return value, nil
	}
	passphrase, err := Ask("Passphrase for the " + k.Name + ": ")
	if errors.Is(err, ErrNoTerminal) {
		return "", fmt.Errorf("the %s needs a passphrase: run ghost in a terminal or set %s: %w", k.Name, k.Variable, err)
	}
	return passphrase, err
}

// Fresh asks twice for a passphrase to protect the key with. A key being made
// takes it from its variable, if that is set.
func (k Key) Fresh() (string, error) {
	if value := os.Getenv(k.Variable); k.Made && value != "" {
		return value, nil
	}
	first, err := Ask("New passphrase for the " + k.Name + ": ")
	if err != nil {
		return "", err
	}
	if first == "" {
		return "", errors.New("the passphrase must not be empty")
	}
	second, err := Ask("Repeat the passphrase: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("the passphrases do not match")
	}
	return first, nil
}

// Attempts is how many times ghost asks before giving up.
const Attempts = 3

// Open returns the contents of a sealed key file. Someone typing gets
// another try after a wrong passphrase. A passphrase from the environment
// does not.
func (k Key) Open(sealed []byte) ([]byte, error) {
	for attempt := 1; ; attempt++ {
		passphrase, err := k.current()
		if err != nil {
			return nil, err
		}
		seed, err := unseal(sealed, passphrase)
		if err == nil {
			return seed, nil
		}
		if !errors.Is(err, ErrWrong) || attempt == Attempts || os.Getenv(k.Variable) != "" {
			return nil, fmt.Errorf("%s: %w", k.Name, err)
		}
		fmt.Fprintln(os.Stderr, "ghost: wrong passphrase, try again")
	}
}

// AskLine writes prompt on the terminal and reads a line from it. Tests
// replace it.
var AskLine = func(prompt string) (string, error) {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", ErrNoTerminal
	}
	defer terminal.Close()
	fmt.Fprint(terminal, prompt)
	return readLine(terminal)
}

// readLine reads up to a newline, a byte at a time so that nothing typed
// after it is taken.
func readLine(terminal *os.File) (string, error) {
	var line []byte
	var next [1]byte
	for {
		n, err := terminal.Read(next[:])
		if err != nil || n == 0 {
			return "", errors.New("could not read from the terminal")
		}
		if next[0] == '\n' {
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		line = append(line, next[0])
	}
}

// prompt writes text on the terminal and reads a line from it
// without showing what is typed. It uses the terminal directly, so it works
// when output is piped, as with --json.
func prompt(text string) (string, error) {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", ErrNoTerminal
	}
	defer terminal.Close()
	var saved syscall.Termios
	err = terminalSettings(terminal, getTermios, &saved)
	if err != nil {
		return "", ErrNoTerminal
	}
	hidden := saved
	hidden.Lflag &^= syscall.ECHO
	err = terminalSettings(terminal, setTermios, &hidden)
	if err != nil {
		return "", err
	}
	restore := func() {
		_ = terminalSettings(terminal, setTermios, &saved)
		fmt.Fprintln(terminal)
	}
	// Ctrl+C must not leave the terminal hiding what is typed.
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-interrupted:
			restore()
			os.Exit(130)
		case <-done:
			signal.Stop(interrupted)
		}
	}()
	defer restore()

	fmt.Fprint(terminal, text)
	return readLine(terminal)
}

func terminalSettings(terminal *os.File, request uintptr, settings *syscall.Termios) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), request, uintptr(unsafe.Pointer(settings)))
	if errno != 0 {
		return errno
	}
	return nil
}
