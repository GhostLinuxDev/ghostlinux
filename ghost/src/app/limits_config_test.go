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
		{"the ceilings", `{"schema":1,"name":"git","max_request_bytes":8589934592,"request_timeout":"3h"}`, ""},
		{"too large", `{"schema":1,"name":"git","max_request_bytes":8589934593}`, "max_request_bytes"},
		{"a negative size", `{"schema":1,"name":"git","max_request_bytes":-1}`, "max_request_bytes"},
		{"too long", `{"schema":1,"name":"git","request_timeout":"4h"}`, "request_timeout"},
		{"not a length of time", `{"schema":1,"name":"git","request_timeout":"3600"}`, "request_timeout"},
		{"a service", `{"schema":1,"name":"agent","kind":"service","request_timeout":"1h"}`, "only the node's app"},
		{"a release limit", `{"schema":1,"name":"louder","max_release_mb":32}`, ""},
		{"a service's release limit", `{"schema":1,"name":"agent","kind":"service","max_release_mb":64}`, ""},
		{"a release limit past the ceiling", `{"schema":1,"name":"louder","max_release_mb":501}`, "max_release_mb"},
		{"a helper's release limit past the ceiling", `{"schema":1,"name":"git","kind":"helper","max_release_mb":501}`, "max_release_mb"},
		{"a negative release limit", `{"schema":1,"name":"louder","max_release_mb":-1}`, "max_release_mb"},
		{"an app's volume", `{"schema":1,"name":"ghostgit","hosts":{"production":{"address":"192.0.2.1","volume":"volume-ghost"}}}`, ""},
		{"a volume for each host", `{"schema":1,"name":"ghostgit","hosts":{"a":{"address":"192.0.2.1","volume":"volume-a"},"b":{"address":"192.0.2.2","volume":"volume-b"}}}`, ""},
		{"a service's volume", `{"schema":1,"name":"postgresql","kind":"service","hosts":{"production":{"address":"192.0.2.1","volume":"volume-db"}}}`, ""},
		{"a helper's volume", `{"schema":1,"name":"git","kind":"helper","hosts":{"production":{"address":"192.0.2.1","volume":"volume-ghost"}}}`, "a helper names no volume"},
		{"a volume given as a device", `{"schema":1,"name":"ghostgit","hosts":{"production":{"address":"192.0.2.1","volume":"/dev/sda"}}}`, "name of an attached volume"},
		{"a volume for the whole app", `{"schema":1,"name":"ghostgit","volume":"volume-ghost"}`, `unknown field "volume"`},
		{"a helper", `{"schema":1,"name":"git","kind":"helper","max_request_bytes":1024}`, "only the node's app"},
		{"an unknown key", `{"schema":1,"name":"ghostgit","volumes":"volume-ghost"}`, `unknown field "volumes"`},
		{"an unknown key in a host", `{"schema":1,"name":"ghostgit","hosts":{"production":{"address":"192.0.2.1","adress":"x"}}}`, `unknown field "adress"`},
		{"two settings objects", `{"schema":1,"name":"ghostgit"} {}`, "unexpected data"},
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
