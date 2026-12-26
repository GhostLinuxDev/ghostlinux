// Package logbuffer keeps the most recent log lines in memory for the deploy
// API.
package logbuffer

import (
	"bytes"
	"sync"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/terminal"
)

// MaxLine caps the bytes kept from one line. It keeps a status response within
// the size ghost reads, even if every byte needs escaping in JSON.
const MaxLine = 500

const truncated = "..."

// Buffer holds the last lines written through its writers. It is safe for
// concurrent use.
type Buffer struct {
	mu    sync.Mutex
	limit int
	lines []string
	next  int // oldest entry once full
}

func New(limit int) *Buffer { return &Buffer{limit: limit} }

// Lines returns the kept lines, oldest first.
func (b *Buffer) Lines() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	lines := make([]string, len(b.lines))
	n := copy(lines, b.lines[b.next:])
	copy(lines[n:], b.lines[:b.next])
	return lines
}

// Writer returns a writer that adds each complete line to the buffer after
// prefix. Give every source its own writer so that partial lines from
// different sources do not mix.
func (b *Buffer) Writer(prefix string) *Writer {
	return &Writer{buffer: b, prefix: prefix}
}

func (b *Buffer) add(line string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.lines) < b.limit {
		b.lines = append(b.lines, line)
	} else if b.limit > 0 {
		b.lines[b.next] = line
		b.next = (b.next + 1) % b.limit
	}
}

type Writer struct {
	buffer  *Buffer
	prefix  string
	mu      sync.Mutex
	partial []byte
	long    bool // the current line has more than partial holds
}

// Write never fails.
func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	for len(p) > 0 {
		chunk, rest, ended := bytes.Cut(p, []byte("\n"))
		p = rest
		if room := MaxLine - len(w.prefix) - len(truncated) - len(w.partial); len(chunk) > room {
			chunk, w.long = chunk[:max(room, 0)], true
		}
		w.partial = append(w.partial, chunk...)
		if ended {
			w.end()
		}
	}
	return n, nil
}

// Flush adds an unfinished line, such as the last output of an exited process.
func (w *Writer) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.partial) > 0 || w.long {
		w.end()
	}
}

func (w *Writer) end() {
	line := terminal.Clean(string(w.partial))
	if w.long {
		line += truncated
	}
	w.buffer.add(w.prefix + line)
	w.partial, w.long = w.partial[:0], false
}
