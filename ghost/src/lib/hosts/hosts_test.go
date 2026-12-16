package hosts

import (
	"testing"
	"time"
)

func TestOptions(t *testing.T) {
	var every Options
	if every.Host != "" || every.JSON || every.Verbose || every.Timeout != 0 {
		t.Errorf("the zero options are %+v, want every host, as text, with no timeout", every)
	}
	one := Options{Host: "production", JSON: true, Timeout: time.Minute}
	copied := one
	copied.Host = ""
	if one.Host != "production" {
		t.Error("changing a copy changed the options")
	}
}
