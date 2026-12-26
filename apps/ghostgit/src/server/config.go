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

var (
	// Git locates subcommands by name, so keep git in execPath.
	gitPath  = "/helpers/git"
	execPath = "/helpers"
	// dataDir is the volume, which holds the repositories and git's home.
	dataDir = "/data"
	// accounts are the tokens in the app's config.
	accounts []tokens.Token
	// Bound concurrent pack-objects processes to limit memory use.
	gitSlots = make(chan struct{}, 4)
	// failedLogins limits the passwords each client may get wrong.
	failedLogins = ratelimit.New(20, time.Minute)
	// Cap decompressed bodies because the proxy counts only wire bytes.
	maxRequestBytes int64 = 8 << 30
)

func reposDir() string { return filepath.Join(dataDir, "repos") }
func homeDir() string  { return filepath.Join(dataDir, "home") }

// readConfig uses GoHost's config file or the local environment.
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

// loadAccounts rejects malformed tokens so a bad config fails deployment.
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

var storage struct {
	mu  sync.Mutex
	err error
}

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
