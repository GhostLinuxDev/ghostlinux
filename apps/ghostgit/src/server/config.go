package server

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/ghostgit/src/tokens"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
)

// The handlers' shared settings, set once by Setup before the server starts,
// and by tests.
var (
	// gitPath is where GoHost puts the git helper, which the app lists in
	// its ghost.json, and execPath the folder git runs its own commands
	// from. The helper keeps its name there, as git runs those by it.
	gitPath  = "/helpers/git"
	execPath = "/helpers"
	// dataDir is the volume, which holds the repositories and git's home.
	dataDir = "/data"
	// accounts are the tokens in the app's config.
	accounts []tokens.Token
	// gitSlots holds one value for each git process running for a fetch or
	// a push: pack-objects on a large repository uses a lot of memory, so
	// further requests wait for a slot.
	gitSlots = make(chan struct{}, 4)
	// failedLogins limits the passwords each client may get wrong.
	failedLogins = ratelimit.New(20, time.Minute)
	// maxRequestBytes is the most a request body may hold, after gzip is
	// undone. The node's proxy counts only the bytes sent, up to
	// max_request_bytes in ghost.json, so this caps what they unzip to. It
	// is the most max_request_bytes may be.
	maxRequestBytes int64 = 8 << 30
)

func reposDir() string { return filepath.Join(dataDir, "repos") }
func homeDir() string  { return filepath.Join(dataDir, "home") }

// readConfig returns the app's settings: the config file GoHost names, or on
// a laptop the environment.
func readConfig() (map[string]string, error) {
	path := os.Getenv(config.FileVariable)
	if path == "" {
		values := map[string]string{}
		for _, line := range os.Environ() {
			name, value, _ := strings.Cut(line, "=")
			values[name] = value
		}
		return values, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return config.Parse(string(data)), nil
}

// loadAccounts reads the tokens from the app's config. A line it can't read
// stops the app, so that a deploy with a mistake in a token fails.
func loadAccounts() error {
	values, err := readConfig()
	if err != nil {
		return err
	}
	parsed, err := tokens.Parse(values)
	if err != nil {
		return err
	}
	if len(parsed) == 0 {
		slog.Warn("no tokens are set, so only public repositories can be read")
	}
	accounts = parsed
	return nil
}

// storage is why the volume can't hold repositories, or nil, which the
// health check reports.
var storage struct {
	mu  sync.Mutex
	err error
}

// prepareStorage makes the folders for repositories and git's home on the
// volume.
func prepareStorage() error {
	_, err := os.Stat(dataDir)
	if err != nil {
		return fmt.Errorf("no volume is mounted at %s: %w", dataDir, err)
	}
	for _, dir := range []string{reposDir(), homeDir()} {
		err := os.MkdirAll(dir, 0o755)
		if err != nil {
			return err
		}
	}
	return nil
}

func setStorage(err error) {
	storage.mu.Lock()
	defer storage.mu.Unlock()
	storage.err = err
}

func storageState() error {
	storage.mu.Lock()
	defer storage.mu.Unlock()
	return storage.err
}

var errTooLarge = errors.New("the request body is too large")
