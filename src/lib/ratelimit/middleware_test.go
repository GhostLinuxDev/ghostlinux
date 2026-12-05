package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMiddleware(t *testing.T) {
	served := 0
	handler := New(2, time.Minute).Middleware(ByAddress, func(w http.ResponseWriter, r *http.Request) {
		served++
	})
	send := func(address string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/events", nil)
		r.RemoteAddr = address
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}

	// One address is limited whichever port it sends from.
	first, second := send("192.0.2.1:1000"), send("192.0.2.1:2000")
	if first.Code != http.StatusOK || second.Code != http.StatusOK {
		t.Fatalf("requests within the limit got %d and %d", first.Code, second.Code)
	}
	third := send("192.0.2.1:3000")
	if third.Code != http.StatusTooManyRequests || third.Header().Get("Retry-After") != "60" {
		t.Fatalf("third request got %d, Retry-After %q", third.Code, third.Header().Get("Retry-After"))
	}
	if served != 2 {
		t.Fatalf("the handler ran %d times, want 2", served)
	}

	// Another address has its own limit.
	other := send("192.0.2.2:1000")
	if other.Code != http.StatusOK {
		t.Fatalf("another address got %d", other.Code)
	}
}

// Wait reports a limit without counting a request against it.
func TestWaitCountsNothing(t *testing.T) {
	l := New(1, time.Minute)
	now := time.Now()
	for range 3 {
		if l.Wait("a", now) != 0 {
			t.Fatal("a client that has sent nothing must not wait")
		}
	}
	if l.Check("a", now) != 0 {
		t.Fatal("Wait counted a request")
	}
	if l.Wait("a", now.Add(20*time.Second)) != 40*time.Second {
		t.Fatal("a client at its limit was not told to wait for the rest of the window")
	}
	if l.Wait("b", now) != 0 || l.Wait("a", now.Add(time.Minute)) != 0 {
		t.Fatal("another client, or the next window, must not wait")
	}
}

func TestLimitStartsAgain(t *testing.T) {
	l := New(1, time.Minute)
	now := time.Now()
	if l.Check("a", now) != 0 || l.Check("a", now.Add(30*time.Second)) != 30*time.Second {
		t.Fatal("the second request in a window was not limited for the rest of it")
	}
	if l.Check("a", now.Add(time.Minute)) != 0 {
		t.Fatal("the limit did not start again after the window")
	}
}
