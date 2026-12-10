package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/operator"
)

// kindService marks a background service in ghost.json, in its release
// manifest and in its deploy intents.
const kindService = "service"

// configName is ghost's config file, relative to the app folder. Its
// presence marks a folder as a GoHost app.
const configName = "secrets/ghost.json"

type appConfig struct {
	Schema int    `json:"schema"`
	Name   string `json:"name"`
	// Kind is "service" for a background service, which runs beside the
	// node's app with no port and no health path. It is empty for the app.
	Kind string `json:"kind,omitempty"`
	// Binary is a background service's executable, relative to its folder,
	// which ghost signs as it is in place of building one.
	Binary string      `json:"binary,omitempty"`
	Build  buildConfig `json:"build"`
	// Run holds the arguments ghost run gives the app on this machine when it
	// is given none, such as ["-reload", "."].
	Run         []string              `json:"run,omitempty"`
	Health      health                `json:"health"`
	Hosts       map[string]deployHost `json:"hosts,omitempty"`
	DefaultHost string                `json:"default_host,omitempty"`
	// Secrets is the folder holding ghost's credentials, relative to the app
	// folder or absolute. It defaults to the operator's config folder,
	// ~/.config/ghost.
	Secrets string `json:"secrets,omitempty"`
	// hostOrder lists the names in Hosts in the order ghost.json gives them.
	// A plain ghost deploy deploys to the first.
	hostOrder []string
}

// deployHost is one node. Beside its address, it holds the settings ghost
// enrol gives the node: an image holds none of them.
type deployHost struct {
	Address string `json:"address"`
	Manual  bool   `json:"manual,omitempty"`
	// HTTPS is the hostname or IPv4 address the node serves to the public.
	// It defaults to the host in Address. A hostname gets a Let's Encrypt
	// certificate.
	HTTPS string `json:"https,omitempty"`
	// RedirectFrom lists more hostnames pointed at the node, such as
	// www.example.com, which it redirects to HTTPS.
	RedirectFrom []string `json:"redirect_from,omitempty"`
	// Ingress makes this an app node, which accepts requests from ingress
	// only, in place of public HTTPS.
	Ingress bool `json:"ingress,omitempty"`
	// Name is the node's Linux hostname and its name on events.
	Name string `json:"name,omitempty"`
	// LogURL is where GoHost on the node posts its events.
	LogURL string `json:"log_url,omitempty"`
	// Private is the node's address on a private network, with the size of
	// that network, such as 10.131.0.7/16, for its second network card.
	Private string `json:"private,omitempty"`
	// Debug logs every request on the node.
	Debug bool `json:"debug,omitempty"`
	// UpdateChannel is the channel of project releases the node upgrades
	// itself to: stable, the default, testing, or none.
	UpdateChannel string `json:"update_channel,omitempty"`
	// UpdateWindow is when each week it may restart for one, such as
	// "tue 03:00" in UTC, for two hours. It defaults to a night-time slot
	// picked from the node's name.
	UpdateWindow string `json:"update_window,omitempty"`
	// UpdateURLs are where it fetches releases, in order, in place of the
	// project's update feed and its GitHub releases.
	UpdateURLs []string `json:"update_urls,omitempty"`
	// UpdateCA is a file holding a private CA, in PEM, that the node trusts
	// for its update URLs, relative to the secrets folder or absolute. Only
	// the checks' local feed needs one.
	UpdateCA string `json:"update_ca,omitempty"`
}

type buildConfig struct {
	Package string   `json:"package"`
	GOOS    string   `json:"goos"`
	GOARCH  string   `json:"goarch"`
	LDFlags string   `json:"ldflags"`
	Tags    []string `json:"tags,omitempty"`
}

type health struct {
	Path    string `json:"path"`
	Timeout string `json:"timeout"`
}

func initialize(dir string, keys bool) (string, error) {
	if err := checkApp(dir); err != nil {
		return "", commandError{2, err}
	}
	name := filepath.Join(dir, configName)
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		return "", commandError{2, fmt.Errorf("create %s: %w", filepath.Dir(configName), err)}
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", commandError{2, fmt.Errorf("create %s: %w", configName, err)}
	}
	config := appConfig{
		Schema: 1,
		Name:   filepath.Base(dir),
		Build:  buildConfig{Package: ".", GOOS: "linux", GOARCH: "amd64", LDFlags: "-s -w"},
		Health: health{Path: "/health", Timeout: "15s"},
	}
	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	writeErr := encoder.Encode(config)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		os.Remove(name)
		if writeErr != nil {
			return "", writeErr
		}
		return "", closeErr
	}
	if !keys {
		return "", nil
	}
	secrets, err := secretsDir(dir, config)
	if err != nil {
		os.Remove(name)
		return "", commandError{3, err}
	}
	publicKey, err := generateDeployKey(secrets)
	if err != nil {
		os.Remove(name)
		return "", commandError{3, err}
	}
	return publicKey, nil
}

func findApp(dir string) (string, appConfig, error) {
	var config appConfig
	for {
		data, err := os.ReadFile(filepath.Join(dir, configName))
		if err == nil {
			if err := json.Unmarshal(data, &config); err != nil {
				return "", config, fmt.Errorf("read %s: %w", configName, err)
			}
			config.hostOrder, err = hostOrder(data)
			if err != nil {
				return "", config, fmt.Errorf("read %s: %w", configName, err)
			}
			if config.Schema != 1 || strings.TrimSpace(config.Name) == "" {
				return "", config, fmt.Errorf("%s requires schema 1 and a nonempty app name", configName)
			}
			if config.Kind != "" {
				err := checkService(dir, config)
				return dir, config, err
			}
			if err := checkApp(dir); err != nil {
				return "", config, err
			}
			if config.Build.GOOS != "linux" || config.Build.GOARCH != "amd64" ||
				!filepath.IsLocal(config.Build.Package) ||
				(config.Build.Package != "." && !strings.HasPrefix(config.Build.Package, "./")) {
				return "", config, fmt.Errorf("%s requires linux/amd64 and a relative build package", configName)
			}
			return dir, config, nil
		}
		if !os.IsNotExist(err) {
			return "", config, err
		}
		parent := filepath.Dir(dir)
		if parent == dir || exists(filepath.Join(dir, "go.mod")) {
			return "", config, fmt.Errorf("not inside a GoHost app: no %s found", configName)
		}
		dir = parent
	}
}

// secretsDir returns the folder holding ghost's credentials. They live in
// the operator's config folder, outside any checkout, so that neither an app
// nor a build sees them. The "secrets" setting in ghost.json names another.
func secretsDir(dir string, config appConfig) (string, error) {
	if config.Secrets != "" {
		if filepath.IsAbs(config.Secrets) {
			return filepath.Clean(config.Secrets), nil
		}
		return filepath.Join(dir, config.Secrets), nil
	}
	secrets, err := operator.Dir()
	if err != nil {
		return "", err
	}
	err = checkOldSecrets(dir, secrets)
	if err != nil {
		return "", err
	}
	return secrets, nil
}

// oldSecretsFolders are the folders ghost kept in gohost/secrets at the Go
// module root before it kept them in the operator's config folder.
var oldSecretsFolders = []string{"deploy", "host-ca", "host", "ingress"}

// checkOldSecrets refuses to go on while credentials are still in
// gohost/secrets at the Go module root above dir, where ghost kept them
// before, and says how to move them to secrets.
func checkOldSecrets(dir, secrets string) error {
	for root := dir; ; root = filepath.Dir(root) {
		if exists(filepath.Join(root, "go.mod")) {
			old := filepath.Join(root, "gohost", "secrets")
			var found []string
			for _, folder := range oldSecretsFolders {
				if exists(filepath.Join(old, folder)) {
					found = append(found, filepath.Join(old, folder))
				}
			}
			if len(found) == 0 {
				return nil
			}
			return fmt.Errorf("ghost's credentials now live in %s, not %s. Move them with: mkdir -p %s && mv %s %s/", secrets, old, secrets, strings.Join(found, " "), secrets)
		}
		if filepath.Dir(root) == root {
			return nil
		}
	}
}

// checkService checks the folder of a background service, which ghost signs
// a prebuilt executable for. It has no Go code of its own, no health path,
// and no config: a service gets an empty environment.
func checkService(dir string, config appConfig) error {
	if config.Kind != kindService {
		return fmt.Errorf("%s: kind must be %q or left out", configName, kindService)
	}
	err := checkRuntime(dir)
	if err != nil {
		return err
	}
	if config.Binary == "" || !filepath.IsLocal(config.Binary) {
		return fmt.Errorf("%s: a service needs \"binary\", the path of its executable inside %s", configName, dir)
	}
	if config.Health.Path != "" {
		return fmt.Errorf("%s: a service has no health path; its health timeout is how long it must stay up", configName)
	}
	for _, name := range []string{serviceConfigName, oldServiceConfigName} {
		if exists(filepath.Join(dir, name)) {
			return fmt.Errorf("a service takes no config, so remove %s", filepath.Join(dir, name))
		}
	}
	return nil
}

// checkRuntime refuses folders that are part of GoHost itself.
func checkRuntime(dir string) error {
	if exists(filepath.Join(dir, "src", "initramfs.list")) ||
		(filepath.Base(dir) == "gohost" && exists(filepath.Join(filepath.Dir(dir), "src", "initramfs.list"))) {
		return fmt.Errorf("the GoHost runtime and repository root cannot be used as an app")
	}
	return nil
}

func checkApp(dir string) error {
	err := checkRuntime(dir)
	if err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return err
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.PackageClauseOnly)
		if err == nil && parsed.Name.Name == "main" {
			return nil
		}
	}
	return fmt.Errorf("%s has no main package at its root", dir)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// hostOrder returns the names of the hosts in ghost.json in the order the file
// gives them, which decoding into a map loses.
func hostOrder(data []byte) ([]string, error) {
	var file struct {
		Hosts json.RawMessage `json:"hosts"`
	}
	err := json.Unmarshal(data, &file)
	if err != nil {
		return nil, err
	}
	if len(file.Hosts) == 0 || string(file.Hosts) == "null" {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(file.Hosts))
	_, err = decoder.Token()
	if err != nil {
		return nil, err
	}
	var names []string
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name, _ := token.(string)
		var host json.RawMessage
		err = decoder.Decode(&host)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names, nil
}
