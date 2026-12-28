package nodeclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/apprelease"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// Releases uses the status snapshot. Only older managers omit the list.
func (client *Client) Releases(ctx context.Context, status *Status) ([]string, error) {
	if status.Releases != nil {
		return status.Releases, nil
	}
	var list struct {
		Releases []struct {
			ID string `json:"id"`
		} `json:"releases"`
	}
	if err := client.Request(ctx, http.MethodGet, "/v1/releases", "", nil, &list); err != nil {
		return nil, err
	}
	ids := make([]string, len(list.Releases))
	for i, release := range list.Releases {
		ids[i] = release.ID
	}
	slices.Sort(ids)
	return ids, nil
}

// Require the full ghost status prefix to avoid accidental matches.
const minReleasePrefix = 12

// ResolveReleasePrefix requires a unique match on the host.
func (client *Client) ResolveReleasePrefix(ctx context.Context, status *Status, prefix string) (string, error) {
	err := checkReleasePrefix(prefix)
	if err != nil {
		return "", err
	}
	releases, err := client.Releases(ctx, status)
	if err != nil {
		return "", err
	}
	return matchRelease(releases, strings.ToLower(prefix))
}

func checkReleasePrefix(prefix string) error {
	notHex := strings.TrimLeft(prefix, "0123456789abcdefABCDEF") != ""
	if notHex || len(prefix) > 64 {
		return fmt.Errorf("the release %q is not a release ID: give its ID, or at least its first %d characters, as ghost status shows them", prefix, minReleasePrefix)
	}
	if len(prefix) < minReleasePrefix {
		return fmt.Errorf("the release prefix %q is too short: give at least the first %d characters of the release ID, as ghost status shows them", prefix, minReleasePrefix)
	}
	return nil
}

// matchRelease returns the one digest in releases that begins with prefix.
func matchRelease(releases []string, prefix string) (string, error) {
	var match string
	for _, id := range releases {
		if isDigest(id) && strings.HasPrefix(id, prefix) {
			if match != "" {
				return "", fmt.Errorf("release prefix %q is ambiguous", prefix)
			}
			match = id
		}
	}
	if match == "" {
		return "", fmt.Errorf("no release matches %q", prefix)
	}
	return match, nil
}

// Inspect includes release IDs and certificate expiry even on older nodes.
func (client *Client) Inspect(ctx context.Context) (Status, error) {
	status, err := client.readStatus(ctx)
	if err != nil {
		return Status{}, err
	}
	err = ServesApp(client.host, status.App, client.app)
	if err != nil {
		return Status{}, err
	}
	status.Nonce = ""
	status.Releases, err = client.Releases(ctx, &status)
	if err != nil {
		return Status{}, err
	}
	if client.Peer != nil {
		status.CertificateExpires = &client.Peer.NotAfter
	}
	return status, nil
}

// Activate selects a stored release for both deploy and rollback.
func (client *Client) Activate(ctx context.Context, id string, signed intent.Signed) error {
	if !apprelease.ValidName(id) {
		return fmt.Errorf("invalid release ID %q", id)
	}
	err := client.RequestJSON(ctx, http.MethodPost, "/v1/releases/"+id+"/activate", signed, nil)
	// Older managers reject named bootstrap IDs before consuming the nonce.
	failure, ok := errors.AsType[StatusError](err)
	if ok && failure.Status == http.StatusBadRequest && failure.code == "invalid_release" && !isDigest(id) {
		return client.RequestJSON(ctx, http.MethodPost, "/v1/rollback", signed, nil)
	}
	return err
}

func isDigest(id string) bool {
	return len(id) == 64 && strings.TrimLeft(id, "0123456789abcdef") == ""
}

// ActivationPoll sets the regular interval. Probe immediately for failures, then
// wait twice the interval for startup to respect per-key rate limits.
var ActivationPoll = time.Second

// WaitForActivation returns the last status at completion or timeout.
func (client *Client) WaitForActivation(ctx context.Context, target string) (Status, error) {
	wait := time.NewTimer(2 * ActivationPoll)
	defer wait.Stop()
	for {
		status, err := client.AppStatus(ctx)
		status.Nonce = ""
		if err != nil {
			return status, err
		}
		if status.Activation.SHA256 == target {
			switch status.Activation.State {
			case "active", "pending_restart", "rolled_back":
				return status, nil
			}
		}
		select {
		case <-ctx.Done():
			return status, ctx.Err()
		case <-wait.C:
		}
		wait.Reset(ActivationPoll)
	}
}
