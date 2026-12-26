package route

import (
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
