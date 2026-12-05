package release

import "testing"

func TestOfExecutable(t *testing.T) {
	id, err := OfExecutable()
	if err != nil || len(id) != 64 {
		t.Fatalf("got %q, %v", id, err)
	}
}
