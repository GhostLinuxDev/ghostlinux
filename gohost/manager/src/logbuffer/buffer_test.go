package logbuffer

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestKeepsLatestLines(t *testing.T) {
	b := New(3)
	w := b.Writer("")
	for i := range 10 {
		fmt.Fprintf(w, "line %d\n", i)
	}
	if got, want := b.Lines(), []string{"line 7", "line 8", "line 9"}; !slices.Equal(got, want) {
		t.Fatalf("lines = %q", got)
	}
}

func TestSourcesDoNotMixPartialLines(t *testing.T) {
	b := New(10)
	a, c := b.Writer("[a] "), b.Writer("[c] ")
	a.Write([]byte("hel"))
	c.Write([]byte("good"))
	a.Write([]byte("lo\r\n\nworld\npart"))
	c.Write([]byte("bye\n"))
	a.Flush()
	a.Flush()
	want := []string{"[a] hello", "[a] ", "[a] world", "[c] goodbye", "[a] part"}
	if got := b.Lines(); !slices.Equal(got, want) {
		t.Fatalf("lines = %q", got)
	}
}

func TestTruncatesLongLines(t *testing.T) {
	b := New(10)
	w := b.Writer("[a] ")
	w.Write([]byte(strings.Repeat("x", MaxLine)))
	w.Write([]byte(strings.Repeat("y", MaxLine) + "\nnext\n"))
	lines := b.Lines()
	if len(lines) != 2 || len(lines[0]) != MaxLine || !strings.HasSuffix(lines[0], "x...") || lines[1] != "[a] next" {
		t.Fatalf("lines = %q", lines)
	}
}

func TestCleansControlCharacters(t *testing.T) {
	b := New(1)
	b.Writer("").Write([]byte("a\x1b[31mred\a\x00\tb\x7f\u009b\xff\n"))
	if got := b.Lines()[0]; got != "a[31mred\tb?" {
		t.Fatalf("line = %q", got)
	}
}

func TestFullBufferFitsInStatusResponse(t *testing.T) {
	b := New(200)
	w := b.Writer("")
	for range 200 {
		w.Write([]byte(strings.Repeat("<", 2*MaxLine) + "\n"))
	}
	data, err := json.Marshal(b.Lines())
	if err != nil {
		t.Fatal(err)
	}
	// ghost reads at most 1 MiB. Leave room for the other status fields.
	if len(data) > 1<<20-4096 {
		t.Fatalf("encoded logs are %d bytes", len(data))
	}
}

func TestConcurrentUse(t *testing.T) {
	b := New(20)
	var wg sync.WaitGroup
	for i := range 4 {
		w := b.Writer(fmt.Sprintf("%d ", i))
		wg.Go(func() {
			for range 100 {
				w.Write([]byte("line\n"))
				b.Lines()
			}
		})
	}
	wg.Wait()
	if len(b.Lines()) != 20 {
		t.Fatalf("kept %d lines", len(b.Lines()))
	}
}

func BenchmarkFullLog(b *testing.B) {
	log := New(200)
	for range 200 {
		log.add("full")
	}
	for b.Loop() {
		log.add("next line")
	}
}
