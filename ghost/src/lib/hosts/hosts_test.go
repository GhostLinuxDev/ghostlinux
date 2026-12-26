package hosts

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
)

func TestOptions(t *testing.T) {
	var every Options
	if every.Host != "" || every.JSON || every.Verbose || every.Timeout != 0 {
		t.Errorf("the zero options are %+v, want every host, as text, with no timeout", every)
	}
	one := Options{Host: "production", JSON: true, Timeout: time.Minute}
	copied := one
	copied.Host = ""
	if one.Host != "production" {
		t.Error("changing a copy changed the options")
	}
}

// An error must stop the command without discarding earlier hosts' JSON.
func TestPartialResults(t *testing.T) {
	app := config.App{Hosts: map[string]config.Host{"a": {}, "b": {}, "c": {}}}
	options := Options{JSON: true, Timeout: time.Second}
	failure := errors.New("offline")
	var out strings.Builder
	err := options.RunForStatus(app, &out, func(host string, multiple bool) (nodeclient.Status, error) {
		switch host {
		case "a":
			return nodeclient.Status{App: "demo"}, nil
		case "b":
			return nodeclient.Status{}, failure
		default:
			t.Fatalf("continued to %s", host)
			return nodeclient.Status{}, nil
		}
	})
	if !errors.Is(err, failure) || err.Error() != "b: offline" || !strings.HasPrefix(out.String(), `[{"host":"a",`) || strings.Count(out.String(), `"host"`) != 1 {
		t.Fatalf("got %q, %v", out.String(), err)
	}
}
