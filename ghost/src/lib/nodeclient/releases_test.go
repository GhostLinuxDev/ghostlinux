package nodeclient

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

func TestReleasePrefix(t *testing.T) {
	// A release prefix must be hex and at least as long as ghost status shows.
	t.Run("release prefix", func(t *testing.T) {
		for _, good := range []string{"a6df76c7f99a", "A6DF76C7F99A2", strings.Repeat("a", 64)} {
			err := checkReleasePrefix(good)
			if err != nil {
				t.Errorf("%q was refused: %v", good, err)
			}
		}
		for _, bad := range []string{"", "a", "a6df76c7f99", "a6df76c7f99g", "a6df76c7f99a-", strings.Repeat("a", 65)} {
			err := checkReleasePrefix(bad)
			if err == nil {
				t.Errorf("%q was accepted", bad)
			}
		}
	})
	// A prefix picks the one release it begins, and refuses none or several.
	t.Run("match release", func(t *testing.T) {
		first := "a6df76c7f99a" + strings.Repeat("1", 52)
		second := "a6df76c7f99a" + strings.Repeat("2", 52)
		other := "594b13cc4cc0" + strings.Repeat("3", 52)
		ids := []Release{{SHA256: first}, {SHA256: second}, {SHA256: other}, {ID: "bootstrap"}}

		got, err := matchRelease(ids, "594b13cc4cc0")
		if err != nil || got != other {
			t.Errorf("matchRelease(594b13cc4cc0) = %q, %v", got, err)
		}
		got, err = matchRelease(ids, first[:13])
		if err != nil || got != first {
			t.Errorf("matchRelease(%s) = %q, %v", first[:13], got, err)
		}
		_, err = matchRelease(ids, "a6df76c7f99a")
		if err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Errorf("a prefix of two releases gave %v", err)
		}
		_, err = matchRelease(ids, "ffffffffffff")
		if err == nil || !strings.Contains(err.Error(), "no release") {
			t.Errorf("a prefix of no release gave %v", err)
		}
	})
}

func TestActivateNamedRelease(t *testing.T) {
	const activate = "/v1/services/git/releases/bootstrap/activate?kind=helper"
	const rollback = "/v1/services/git/rollback?kind=helper"
	for _, test := range []struct {
		code    string
		want    []string
		wantErr bool
	}{
		{"", []string{activate}, false},
		{"invalid_release", []string{activate, rollback}, false},
		{"invalid_health", []string{activate}, true},
	} {
		var paths []string
		transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			paths = append(paths, r.URL.RequestURI())
			w := httptest.NewRecorder()
			if test.code != "" && len(paths) == 1 {
				w.WriteHeader(http.StatusBadRequest)
				w.WriteString(`{"code":"` + test.code + `","error":"rejected"}`)
			} else {
				w.WriteHeader(http.StatusAccepted)
			}
			return w.Result(), nil
		})
		client := Client{baseURL: "https://node.test", app: "git", kind: "helper", http: &http.Client{Transport: transport}}
		err := client.Activate(t.Context(), "bootstrap", intent.Signed{})
		if (err != nil) != test.wantErr || !slices.Equal(paths, test.want) {
			t.Errorf("%q: paths %v, error %v", test.code, paths, err)
		}
	}
}
