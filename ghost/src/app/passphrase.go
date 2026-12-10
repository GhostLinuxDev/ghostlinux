package app

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unsafe"
)

// A sealedKey names a key that ghost keeps encrypted with a passphrase.
type sealedKey struct {
	// name completes "passphrase for the ...".
	name string
	// variable supplies the passphrase when no one is there to type it, as
	// in make check-deploy. Other programs run by the same user can read a
	// process's environment, so prefer the prompt.
	variable string
	// made says the key is one ghost is making, so variable gives the
	// passphrase to seal it with, which is not asked for twice.
	made bool
}

var deployKey = sealedKey{"deploy key", "GHOST_PASSPHRASE", false}

// errNoTerminal means there is nowhere to ask for a passphrase.
var errNoTerminal = errors.New("there is no terminal to ask for a passphrase on")

// askPassphrase is how ghost asks for a passphrase. Tests replace it.
var askPassphrase = promptPassphrase

// current returns the key's passphrase, from the environment or by asking.
func (k sealedKey) current() (string, error) {
	if value := os.Getenv(k.variable); value != "" {
		return value, nil
	}
	passphrase, err := askPassphrase("Passphrase for the " + k.name + ": ")
	if errors.Is(err, errNoTerminal) {
		return "", fmt.Errorf("the %s needs a passphrase: run ghost in a terminal or set %s: %w", k.name, k.variable, err)
	}
	return passphrase, err
}

// fresh asks twice for a passphrase to protect the key with. A key being made
// takes it from its variable, if that is set.
func (k sealedKey) fresh() (string, error) {
	if value := os.Getenv(k.variable); k.made && value != "" {
		return value, nil
	}
	first, err := askPassphrase("New passphrase for the " + k.name + ": ")
	if err != nil {
		return "", err
	}
	if first == "" {
		return "", errors.New("the passphrase must not be empty")
	}
	second, err := askPassphrase("Repeat the passphrase: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("the passphrases do not match")
	}
	return first, nil
}

// passphraseAttempts is how many times ghost asks before giving up.
const passphraseAttempts = 3

// open returns the contents of a sealed key file. Someone typing gets
// another try after a wrong passphrase. A passphrase from the environment
// does not.
func (k sealedKey) open(sealed []byte) ([]byte, error) {
	for attempt := 1; ; attempt++ {
		passphrase, err := k.current()
		if err != nil {
			return nil, err
		}
		seed, err := openSeed(sealed, passphrase)
		if err == nil {
			return seed, nil
		}
		if !errors.Is(err, errWrongPassphrase) || attempt == passphraseAttempts || os.Getenv(k.variable) != "" {
			return nil, fmt.Errorf("%s: %w", k.name, err)
		}
		fmt.Fprintln(os.Stderr, "ghost: wrong passphrase, try again")
	}
}

// askLine writes prompt on the terminal and reads a line from it. Tests
// replace it.
var askLine = func(prompt string) (string, error) {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errNoTerminal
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

// promptPassphrase writes prompt on the terminal and reads a line from it
// without showing what is typed. It uses the terminal directly, so it works
// when output is piped, as with --json.
func promptPassphrase(prompt string) (string, error) {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errNoTerminal
	}
	defer terminal.Close()
	var saved syscall.Termios
	err = terminalSettings(terminal, getTermios, &saved)
	if err != nil {
		return "", errNoTerminal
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

	fmt.Fprint(terminal, prompt)
	return readLine(terminal)
}

func terminalSettings(terminal *os.File, request uintptr, settings *syscall.Termios) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), request, uintptr(unsafe.Pointer(settings)))
	if errno != 0 {
		return errno
	}
	return nil
}
