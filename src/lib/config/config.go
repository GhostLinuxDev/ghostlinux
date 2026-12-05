// Package config reads a service's settings and secrets. On a GoHost node they
// come from the config file sent with a deploy. Elsewhere, and for names the
// file leaves out, they come from the environment.
package config

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"sync"
)

// FileVariable names the environment variable holding the config file's path.
// GoHost sets it when the node has a config for the service.
const FileVariable = "GOHOST_CONFIG_FILE"

var (
	once   sync.Once
	values map[string]string
)

// Get returns the value of name, or "" when it is not set.
func Get(name string) string {
	once.Do(load)
	value, found := values[name]
	if found {
		return value
	}
	return os.Getenv(name)
}

func load() {
	path := os.Getenv(FileVariable)
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		// The service can still run on what the environment provides.
		os.Stderr.WriteString("config: " + err.Error() + "\n")
		return
	}
	values = Parse(string(data))
}

// Parse reads NAME=value lines. It skips blank lines and lines starting with
// #, and removes one pair of quotes around a value.
func Parse(text string) map[string]string {
	parsed := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		name, value, found := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !found || name == "" || strings.HasPrefix(line, "#") {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		parsed[name] = value
	}
	return parsed
}

// GetPEM returns a certificate or key stored under name. A config value is
// one line, so PEM data is stored base64 encoded, as "base64 < cert.pem"
// prints it. It returns nil when name is not set.
func GetPEM(name string) ([]byte, error) {
	value := Get(name)
	if value == "" {
		return nil, nil
	}
	data, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(value), ""))
	if err != nil {
		return nil, fmt.Errorf("%s is not base64: %w", name, err)
	}
	return data, nil
}
