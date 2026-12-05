package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

func rollback(dir string, config appConfig, options deployOptions, target string) error {
	host, destination, err := resolveDeployHost(config, options.host)
	if err != nil {
		return err
	}
	if options.timeout <= 0 {
		return commandError{2, fmt.Errorf("--timeout must be positive")}
	}
	client, err := newDeployClient(dir, config, host, destination.Address, options.verbose)
	if err != nil {
		return err
	}
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()

	var before deployStatus
	if err := client.request(ctx, http.MethodGet, "/v1/status", "", nil, &before); err != nil {
		return err
	}
	err = servesApp(host, before.App, config.Name)
	if err != nil {
		return err
	}
	nonce := before.Nonce
	before.Nonce = ""
	switch {
	case target == "":
		target = before.Previous
		if target == "" {
			return fmt.Errorf("no previous release is available on %s", host)
		}
	case target == before.Previous || target == before.Current || target == before.Selected:
		// A release reported by status can also be a named bootstrap release.
	default:
		target, err = client.resolveReleasePrefix(ctx, target)
		if err != nil {
			return err
		}
	}
	if before.Current == target && before.Selected == target {
		return printDeployStatus(before, options.asJSON)
	}
	config, err = withHealth(config)
	if err != nil {
		return err
	}
	// The release starts with the config in this folder, as a deploy's does.
	// A background service has none.
	var serviceConfig []byte
	if config.Kind != kindService {
		serviceConfig, _, err = client.sendConfig(ctx, dir)
		if err != nil {
			return err
		}
	}
	request, err := authorize(dir, config, nonce, target, serviceConfig)
	if err != nil {
		return err
	}
	body, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if err := client.request(ctx, http.MethodPost, "/v1/rollback", "application/json", bytes.NewReader(body), nil); err != nil {
		return err
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		var after deployStatus
		if err := client.request(ctx, http.MethodGet, "/v1/status", "", nil, &after); err != nil {
			return err
		}
		err = servesApp(host, after.App, config.Name)
		if err != nil {
			return err
		}
		after.Nonce = ""
		if after.Activation.SHA256 == target {
			switch after.Activation.State {
			case "active":
				return printDeployStatus(after, options.asJSON)
			case "pending_restart":
				if !options.asJSON {
					fmt.Printf("Release %s selected on %s. Restart GoHost to activate it.\n", target, host)
				}
				return printDeployStatus(after, options.asJSON)
			case "rolled_back":
				if !options.asJSON {
					printLogs(os.Stdout, after.Logs, resultLogLines)
				}
				return fmt.Errorf("rollback target %s did not activate: %s", target, after.Activation.Error)
			}
		}
		select {
		case <-ctx.Done():
			return commandError{5, fmt.Errorf("waiting for rollback to %s: %w", target, ctx.Err())}
		case <-ticker.C:
		}
	}
}

func (client *deployClient) resolveReleasePrefix(ctx context.Context, prefix string) (string, error) {
	var releases struct {
		Releases []struct {
			SHA256 string `json:"sha256"`
		} `json:"releases"`
	}
	if err := client.request(ctx, http.MethodGet, "/v1/releases", "", nil, &releases); err != nil {
		return "", err
	}
	var match string
	for _, release := range releases.Releases {
		if strings.HasPrefix(release.SHA256, prefix) {
			if match != "" {
				return "", fmt.Errorf("release prefix %q is ambiguous", prefix)
			}
			match = release.SHA256
		}
	}
	if match == "" {
		return "", fmt.Errorf("no release matches %q", prefix)
	}
	return match, nil
}
