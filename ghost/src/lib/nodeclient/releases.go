package nodeclient

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Release identifies a stored release. Named bootstrap releases have no SHA256.
type Release struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

// Releases lists the host's stored releases, including named bootstrap releases.
func (client *Client) Releases(ctx context.Context) ([]Release, error) {
	var list struct {
		Releases []Release `json:"releases"`
	}
	err := client.Request(ctx, http.MethodGet, "/v1/releases", "", nil, &list)
	return list.Releases, err
}

// minReleasePrefix is the fewest characters of a release ID ghost rollback
// -to accepts: as many as ghost status shows. A shorter prefix could match a
// release by a typo, or the start of an ID pasted by half.
const minReleasePrefix = 12

// ResolveReleasePrefix returns the ID of the one release on the host that
// begins with prefix.
func (client *Client) ResolveReleasePrefix(ctx context.Context, prefix string) (string, error) {
	err := checkReleasePrefix(prefix)
	if err != nil {
		return "", err
	}
	releases, err := client.Releases(ctx)
	if err != nil {
		return "", err
	}
	return matchRelease(releases, strings.ToLower(prefix))
}

// checkReleasePrefix refuses a release prefix that is not hex or is shorter
// than minReleasePrefix.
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
func matchRelease(releases []Release, prefix string) (string, error) {
	var match string
	for _, release := range releases {
		id := release.SHA256
		if strings.HasPrefix(id, prefix) {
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

// Inspect includes stored release IDs and certificate expiry for ghost status.
// This read-only command also works on old nodes that Status refuses.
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
	releases, err := client.Releases(ctx)
	if err != nil {
		return Status{}, err
	}
	status.Releases = make([]string, 0, len(releases))
	for _, r := range releases {
		status.Releases = append(status.Releases, r.ID)
	}
	slices.Sort(status.Releases)
	if client.Peer != nil {
		status.CertificateExpires = &client.Peer.NotAfter
	}
	return status, nil
}

// ActivationPoll is how often ghost asks a node whether the release it
// activated is running. It asks once straight away, for a release that
// needs no start or fails at once, and then leaves the app twice this long
// before it asks again, since a start takes two or three seconds. The node
// limits how often a key may ask.
var ActivationPoll = time.Second

// WaitForActivation returns the last status when the requested release reaches
// a final state or the deadline passes. Each command reports the outcome itself.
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
