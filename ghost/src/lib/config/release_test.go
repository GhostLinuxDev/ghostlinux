package config

import (
	"testing"
)

func TestReleaseLimit(t *testing.T) {
	for _, test := range []struct {
		name   string
		config App
		want   int64
	}{
		{"an app's own", App{}, 64 << 20},
		{"a service's own", App{Kind: KindService}, 64 << 20},
		{"a larger one", App{MaxReleaseMB: 128}, 128 << 20},
	} {
		if got := ReleaseLimit(test.config); got != test.want {
			t.Errorf("%s: %d, want %d", test.name, got, test.want)
		}
	}
}
