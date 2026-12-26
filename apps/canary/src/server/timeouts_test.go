package server

import (
	"testing"
	"time"
)

func TestAppTimeouts(t *testing.T) {
	server := newHTTPServer()
	if server.ReadHeaderTimeout <= 0 || server.IdleTimeout <= 0 || server.Handler == nil {
		t.Fatalf("headers %s, idle %s", server.ReadHeaderTimeout, server.IdleTimeout)
	}
	if server.ReadTimeout != readTimeout || server.WriteTimeout != writeTimeout || writeTimeout <= readTimeout {
		t.Fatalf("read %s, write %s", server.ReadTimeout, server.WriteTimeout)
	}
	if readTimeout > 5*time.Minute || writeTimeout > 10*time.Minute {
		t.Fatalf("read %s and write %s are past GoHost's limits", readTimeout, writeTimeout)
	}
}
