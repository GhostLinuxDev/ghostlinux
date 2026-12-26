package app

import (
	"testing"
)

func TestVersion(t *testing.T) {
	for _, asJSON := range []bool{false, true} {
		err := runVersion(asJSON)
		if err != nil {
			t.Errorf("JSON %t: %v", asJSON, err)
		}
	}
}
