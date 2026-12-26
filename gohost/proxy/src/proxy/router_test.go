package proxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

func TestSwitchWhileServing(t *testing.T) {
	dir := t.TempDir()
	var r router
	serve := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "https://app.test/", nil))
		return w
	}
	publish := func(fn http.HandlerFunc) {
		s := httptest.NewServer(fn)
		t.Cleanup(s.Close)
		port := s.Listener.Addr().(*net.TCPAddr).Port
		if err := (route.Target{Port: port}).Publish(dir); err != nil {
			t.Fatal(err)
		}
		r.refresh(dir)
	}
	if got := serve().Code; got != 503 {
		t.Fatal(got)
	}
	started, finish := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(finish) })
	defer release()
	publish(func(w http.ResponseWriter, req *http.Request) {
		close(started)
		<-finish
		io.WriteString(w, "old")
	})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- serve() }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("no request")
	}
	publish(func(w http.ResponseWriter, req *http.Request) { io.WriteString(w, "new") })
	if got := serve().Body.String(); got != "new" {
		t.Fatal(got)
	}
	if err := os.WriteFile(filepath.Join(dir, route.File), []byte("{"), 0644); err != nil {
		t.Fatal(err)
	}
	r.refresh(dir)
	if got := serve().Code; got != 503 {
		t.Fatal(got)
	}
	release()
	select {
	case w := <-done:
		if got := w.Body.String(); got != "old" {
			t.Fatal(got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("request never returned")
	}
}
