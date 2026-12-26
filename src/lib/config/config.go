// Package config reads deployed service settings and secrets, falling back to the
// environment for missing names.
package config

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"sync"
)

// FileVariable names the config path variable set by GoHost.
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

// Parse skips blank and # lines and strips one pair of quotes from values.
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

// Decode single-line base64 PEM values. Missing entries return nil.
func getPEM(name string) ([]byte, error) {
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
