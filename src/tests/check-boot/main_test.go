package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serveInfo(t *testing.T, body string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestCheckHTTP(t *testing.T) {
	version := strings.Repeat("ab", 32)
	good := serveInfo(t, `{"hostname":"ghost","ip":"10.0.2.15","app_version":"`+version+`"}`)
	if err := checkHTTP(context.Background(), good); err != nil {
		t.Errorf("valid app info: %v", err)
	}
	for name, body := range map[string]string{
		"wrong IP":      `{"hostname":"ghost","ip":"10.0.2.16","app_version":"` + version + `"}`,
		"short version": `{"hostname":"ghost","ip":"10.0.2.15","app_version":"abcd"}`,
		"no hostname":   `{"hostname":"","ip":"10.0.2.15","app_version":"` + version + `"}`,
		"not JSON":      `ok`,
	} {
		if err := checkHTTP(context.Background(), serveInfo(t, body)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
