package proxy

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

func TestSwitchWhileServing(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	input, output := route.NewReader(reader), json.NewEncoder(writer)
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
		if err := output.Encode(route.Target{Port: port}); err != nil {
			t.Fatal(err)
		}
		if err := r.read(input); err != nil {
			t.Fatal(err)
		}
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
	if err := output.Encode(route.Target{}); err != nil {
		t.Fatal(err)
	}
	if err := r.read(input); err != nil {
		t.Fatal(err)
	}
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

func TestLostOrInvalidRouteFailsClosed(t *testing.T) {
	for _, msg := range []string{"", "{", strings.Repeat(" ", 513) + "{}\n", `{"port":44678}`, `{"port":3000,"request_timeout":1}`} {
		var r router
		r.replace(route.Target{Port: 39000})
		if err := r.read(route.NewReader(strings.NewReader(msg + "\n"))); err == nil || r.current.Load() != nil {
			t.Errorf("kept serving after %q", msg)
		}
	}
}
