package proxy

import (
	"crypto/tls"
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

	"github.com/ghostlinuxdev/ghostlinux/gohost/proxy/src/server"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/route"
)

func publicHandler(t *testing.T, r *router) http.Handler {
	t.Helper()
	certificate := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }
	s, err := server.Setup("app.test", nil, certificate, r.lookup)
	if err != nil {
		t.Fatal(err)
	}
	return s.Handler
}

func TestSwitchWhileServing(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	input, output := route.NewReader(reader), json.NewEncoder(writer)
	var r router
	public := publicHandler(t, &r)
	serve := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		public.ServeHTTP(w, httptest.NewRequest("GET", "https://app.test/", nil))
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

// Switch after the body check, while the guard is setting the old deadline.
type switchingWriter struct {
	*httptest.ResponseRecorder
	switchRoute func()
	read, write time.Time
}

func (w *switchingWriter) SetReadDeadline(d time.Time) error {
	w.read = d
	if w.switchRoute != nil {
		w.switchRoute()
	}
	return nil
}

func (w *switchingWriter) SetWriteDeadline(d time.Time) error {
	w.write = d
	return nil
}

func TestSwitchDuringGuard(t *testing.T) {
	target := func(name string, size int64, timeout time.Duration) route.Target {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			io.WriteString(w, name)
		}))
		t.Cleanup(s.Close)
		return route.Target{Port: s.Listener.Addr().(*net.TCPAddr).Port,
			Limits: route.Limits{MaxRequestBytes: size, RequestTimeout: timeout}}
	}
	old := target("old", 5, time.Hour)
	next := target("new", 3, time.Minute)
	var r router
	r.replace(old)
	public := publicHandler(t, &r)
	for _, test := range []struct {
		body, want  string
		timeout     time.Duration
		switchRoute func()
	}{
		{"large", "old", time.Hour, func() { r.replace(next) }},
		{"new", "new", time.Minute, nil},
	} {
		w := &switchingWriter{ResponseRecorder: httptest.NewRecorder(), switchRoute: test.switchRoute}
		req := httptest.NewRequest("POST", "https://app.test/", strings.NewReader(test.body))
		start := time.Now()
		public.ServeHTTP(w, req)
		if w.Body.String() != test.want || w.read != w.write || w.read.Before(start.Add(test.timeout)) || w.read.After(time.Now().Add(test.timeout)) {
			t.Fatalf("got %q with deadlines %v and %v, want %q with %v", w.Body, w.read, w.write, test.want, test.timeout)
		}
	}
	w := httptest.NewRecorder()
	public.ServeHTTP(w, httptest.NewRequest("POST", "https://app.test/", strings.NewReader("large")))
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("new release accepted old body size, got %d", w.Code)
	}
}
