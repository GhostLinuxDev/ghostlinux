package signing

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

type macKeychain struct {
	run func(input string, args ...string) ([]byte, error)
}

func init() {
	store = macKeychain{runSecurity}
}

func runSecurity(input string, args ...string) ([]byte, error) {
	if os.Getenv("GHOST_NO_KEYCHAIN") == "1" {
		return nil, errors.New("Keychain access disabled")
	}
	cmd := exec.Command("/usr/bin/security", args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = strings.NewReader(input)
	// Don't include any subprocess output in errors or logs.
	return cmd.Output()
}

const service = "ghost.deploy"

// Identify this exact encrypted key, even when its .pub file is absent.
func account(sealed []byte) string { return fmt.Sprintf("%x", sha256.Sum256(sealed)) }

// errSecItemNotFound (-25300) truncated to a process exit status.
func missing(err error) bool {
	var status *exec.ExitError
	return errors.As(err, &status) && status.ExitCode() == 44
}

func (k macKeychain) get(sealed []byte) (string, error) {
	out, err := k.run("", "find-generic-password", "-s", service, "-a", account(sealed), "-w")
	if missing(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(string(out), "\n"))
	return string(data), err
}

func (k macKeychain) save(sealed []byte, phrase string) error {
	// security -i reads a command from stdin. Base64 keeps user input out of
	// the command syntax and avoids find -w's hex conversion of non-ASCII bytes.
	line := fmt.Sprintf("add-generic-password -s %s -a %s -U -w %s\n", service, account(sealed), base64.StdEncoding.EncodeToString([]byte(phrase)))
	if len(line) >= 4096 {
		return errors.New("deploy passphrase too long for macOS security")
	}
	if _, err := k.run(line, "-i"); err != nil {
		return fmt.Errorf("saving deploy passphrase in macOS Keychain: %w", err)
	}
	return nil
}

func (k macKeychain) delete(sealed []byte) error {
	_, err := k.run("", "delete-generic-password", "-s", service, "-a", account(sealed))
	if err != nil && !missing(err) {
		return fmt.Errorf("deleting deploy passphrase from macOS Keychain: %w", err)
	}
	return nil
}
