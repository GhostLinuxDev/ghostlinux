package route

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"
)

func TestTargets(t *testing.T) {
	for _, target := range []Target{
		{}, {Port: 42345}, {Port: 31234, Limits: Limits{RequestTimeout: MaxRequestTimeout, MaxRequestBytes: MaxRequestBytes}},
	} {
		if err := target.Validate(); err != nil {
			t.Errorf("%+v: %v", target, err)
		}
	}
	if (Target{}).Address() != "" || (Target{Port: 42345}).Address() != "127.0.0.1:42345" {
		t.Fatal("unexpected loopback address")
	}
	for _, target := range []Target{
		{Port: -1}, {Port: 80}, {Port: 443}, {Port: 44678}, {Port: 65536},
		{Port: 3000, Limits: Limits{RequestTimeout: time.Millisecond}},
		{Port: 3000, Limits: Limits{RequestTimeout: MaxRequestTimeout + 1}},
		{Port: 3000, Limits: Limits{MaxRequestBytes: -1}},
		{Port: 3000, Limits: Limits{MaxRequestBytes: MaxRequestBytes + 1}},
	} {
		if target.Validate() == nil {
			t.Errorf("accepted %+v", target)
		}
	}
}

func TestUpdateFrames(t *testing.T) {
	var pipe bytes.Buffer
	targets := []Target{{Port: 12345, Limits: Limits{MaxRequestBytes: MaxRequestBytes, RequestTimeout: MaxRequestTimeout}}, {}}
	for _, want := range targets {
		frame, err := want.Frame()
		if err != nil {
			t.Fatal(err)
		}
		pipe.Write(frame)
	}
	reader := NewReader(&pipe)
	for _, want := range targets {
		got, err := reader.Read()
		if err != nil || got != want {
			t.Fatalf("got %+v, %v, want %+v", got, err, want)
		}
	}
	if _, err := reader.Read(); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if _, err := (Target{Port: 44678}).Frame(); err == nil {
		t.Fatal("encoded a reserved port")
	}
}
