package outbound

import (
	"slices"
	"testing"
)

func TestCheck(t *testing.T) {
	many := make([]int, MaxPorts+1)
	for i := range many {
		many[i] = i + 1
	}
	tests := []struct {
		name  string
		ports []int
		ok    bool
	}{
		{"none", nil, true},
		{"https and postgres", []int{443, 5432}, true},
		{"highest", []int{65535}, true},
		{"zero", []int{0}, false},
		{"negative", []int{-1}, false},
		{"too high", []int{65536}, false},
		{"falling", []int{5432, 443}, false},
		{"repeated", []int{443, 443}, false},
		{"most allowed", many[:MaxPorts], true},
		{"too many", many, false},
	}
	for _, test := range tests {
		err := Check(test.ports)
		if (err == nil) != test.ok {
			t.Errorf("%s: Check(%v) = %v", test.name, test.ports, err)
		}
	}
}

func TestFormatAndParse(t *testing.T) {
	for _, ports := range [][]int{nil, {443}, {80, 443, 5432}} {
		text := Format(ports)
		got, err := Parse(text)
		if err != nil || !slices.Equal(got, ports) {
			t.Errorf("Parse(%q) = %v, %v, want %v", text, got, err, ports)
		}
	}
	for _, text := range []string{"", "443,", "x", "443,80", "0", "443 5432"} {
		_, err := Parse(text)
		if err == nil {
			t.Errorf("Parse(%q) returned no error", text)
		}
	}
}
