package appbuild

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/artifact"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
)

// ReadRelease checks that the signed artifacts match the app and each other.
func ReadRelease(bin string, app config.App) (nodeclient.ReleaseFiles, Manifest, error) {
	files := nodeclient.ReleaseFiles{Binary: filepath.Join(bin, "app")}
	var manifest Manifest
	for _, file := range []struct {
		name string
		data *[]byte
	}{{"manifest.json", &files.Manifest}, {"manifest.sig", &files.Signature}} {
		data, err := os.ReadFile(filepath.Join(bin, file.name))
		if err != nil {
			return files, manifest, fmt.Errorf("read signed artifact %s: %w", file.name, err)
		}
		*file.data = data
	}
	if err := json.Unmarshal(files.Manifest, &manifest); err != nil {
		return files, manifest, fmt.Errorf("decode release manifest: %w", err)
	}
	size, sum, err := artifact.HashFile(files.Binary)
	if err != nil {
		return files, manifest, fmt.Errorf("read signed artifact app: %w", err)
	}
	if manifest.Schema != 1 || manifest.App != app.Name || manifest.Kind != app.Kind || !slices.Equal(manifest.Helpers, app.Helpers) ||
		manifest.MaxRequestBytes != app.MaxRequestBytes || manifest.RequestTimeout != app.RequestTimeout ||
		manifest.MaxReleaseMB != app.MaxReleaseMB || manifest.Size != size ||
		manifest.SHA256 != sum || len(files.Signature) != ed25519.SignatureSize {
		return files, manifest, fmt.Errorf("signed artifacts do not match the app and manifest; run ghost build")
	}
	return files, manifest, nil
}

// LocalBuild returns the ID on the node whose status is given of the
// release in the app's bin folder, or "" when there is none.
func LocalBuild(dir string, status nodeclient.Status) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "bin", "manifest.json"))
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var manifest Manifest
	err = json.Unmarshal(data, &manifest)
	if err != nil {
		return "", fmt.Errorf("read local release manifest: %w", err)
	}
	return manifest.IDOn(status), nil
}
