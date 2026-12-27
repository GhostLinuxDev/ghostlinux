package deploy

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"time"
)

// Health records the app check from the signed activation intent.
type Health struct {
	Path    string
	Timeout time.Duration
}

func saveHealth(root, id string, health Health) error {
	data, err := json.Marshal(health)
	if err != nil {
		return err
	}
	return WriteFileSynced(filepath.Join(root, "releases", id), "health", data)
}

// HealthFor uses the CLI defaults for releases deployed before checks were saved.
func HealthFor(root, id string) Health {
	var health Health
	data, err := os.ReadFile(filepath.Join(root, "releases", id, "health"))
	if err == nil {
		err = json.Unmarshal(data, &health)
		if err == nil && validHealth(health.Path, health.Timeout) {
			return health
		}
	}
	if !errors.Is(err, os.ErrNotExist) {
		log.Printf("GoHost: invalid health check for %s, using defaults", id)
	}
	return Health{Path: "/health", Timeout: 15 * time.Second}
}
