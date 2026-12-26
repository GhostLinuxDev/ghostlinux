package apprelease

import (
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

func TestAppLimits(t *testing.T) {
	for _, test := range []struct {
		name, kind string
		maxBytes   int64
		timeout    string
		want       route.Limits
		wantErr    string
	}{
		{name: "none"},
		{name: "none for a service", kind: KindService},
		{name: "both", maxBytes: 4 << 30, timeout: "1h", want: route.Limits{MaxRequestBytes: 4 << 30, RequestTimeout: time.Hour}},
		{name: "the ceilings", maxBytes: MaxRequestBytes, timeout: "3h", want: route.Limits{MaxRequestBytes: MaxRequestBytes, RequestTimeout: MaxRequestTimeout}},
		{name: "a lower size alone", maxBytes: 1 << 20, want: route.Limits{MaxRequestBytes: 1 << 20}},
		{name: "too large", maxBytes: MaxRequestBytes + 1, wantErr: "max_request_bytes"},
		{name: "a negative size", maxBytes: -1, wantErr: "max_request_bytes"},
		{name: "too long", timeout: "3h1s", wantErr: "request_timeout"},
		{name: "too short", timeout: "10ms", wantErr: "request_timeout"},
		{name: "not a length of time", timeout: "soon", wantErr: "request_timeout"},
		{name: "a service", kind: KindService, maxBytes: 1 << 20, wantErr: "only an app's release"},
		{name: "a helper", kind: KindHelper, timeout: "1h", wantErr: "only an app's release"},
	} {
		got, err := AppLimits(test.kind, test.maxBytes, test.timeout)
		if test.wantErr == "" {
			if err != nil || got != test.want {
				t.Errorf("%s: got %+v, %v; want %+v", test.name, got, err, test.want)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), test.wantErr) {
			t.Errorf("%s: got %v, want an error about %q", test.name, err, test.wantErr)
		}
	}
}

func TestCheckVolume(t *testing.T) {
	for _, test := range []struct {
		name, kind, volume, wantErr string
	}{
		{name: "none"},
		{name: "none for a helper", kind: KindHelper},
		{name: "an app's", volume: "volume-ghost"},
		{name: "a service's", kind: KindService, volume: "volume-db"},
		{name: "a helper's", kind: KindHelper, volume: "volume-ghost", wantErr: "a helper names no volume"},
		{name: "a path", volume: "../boot", wantErr: "name of an attached volume"},
		{name: "a device", volume: "/dev/sda", wantErr: "name of an attached volume"},
	} {
		err := CheckVolume(test.kind, test.volume)
		if test.wantErr == "" {
			if err != nil {
				t.Errorf("%s: %v", test.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), test.wantErr) {
			t.Errorf("%s: got %v, want an error about %q", test.name, err, test.wantErr)
		}
	}
}

func TestReleaseLimit(t *testing.T) {
	for _, test := range []struct {
		name    string
		mb      int64
		want    int64
		wantErr bool
	}{
		{name: "the node's own", want: 64 << 20},
		{name: "a larger one", mb: 128, want: 128 << 20},
		{name: "a smaller one", mb: 1, want: 1 << 20},
		{name: "the ceiling", mb: 500, want: 500 << 20},
		{name: "past the ceiling", mb: 501, wantErr: true},
		{name: "negative", mb: -1, wantErr: true},
	} {
		got, err := ReleaseLimit(test.mb)
		if test.wantErr {
			if err == nil || !strings.Contains(err.Error(), "max_release_mb") {
				t.Errorf("%s: got %d, %v; want an error about max_release_mb", test.name, got, err)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("%s: got %d, %v; want %d", test.name, got, err, test.want)
		}
	}
}
