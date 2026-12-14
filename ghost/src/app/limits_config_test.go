package app

import (
	"strings"
	"testing"
)

func TestRequestLimitsConfig(t *testing.T) {
	for _, test := range []struct {
		name, config, wantErr string
	}{
		{"both limits", `{"schema":1,"name":"git","max_request_bytes":4294967296,"request_timeout":"1h"}`, ""},
		{"the ceilings", `{"schema":1,"name":"git","max_request_bytes":17179869184,"request_timeout":"6h"}`, ""},
		{"too large", `{"schema":1,"name":"git","max_request_bytes":17179869185}`, "max_request_bytes"},
		{"a negative size", `{"schema":1,"name":"git","max_request_bytes":-1}`, "max_request_bytes"},
		{"too long", `{"schema":1,"name":"git","request_timeout":"7h"}`, "request_timeout"},
		{"not a length of time", `{"schema":1,"name":"git","request_timeout":"3600"}`, "request_timeout"},
		{"a service", `{"schema":1,"name":"agent","kind":"service","request_timeout":"1h"}`, "only the node's app"},
		{"a helper", `{"schema":1,"name":"git","kind":"helper","max_request_bytes":1024}`, "only the node's app"},
	} {
		dir := writeGhostConfig(t, test.config)
		_, _, err := findApp(dir)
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
