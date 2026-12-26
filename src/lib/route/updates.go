package route

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
)

// A route update fits in one atomic pipe write, even at the minimum
// POSIX PIPE_BUF. The proxy reads one complete snapshot per line.
const maxFrame = 512

func (t Target) Frame() ([]byte, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}
	if len(data) >= maxFrame {
		return nil, errors.New("route update too large")
	}
	return append(data, '\n'), nil
}

type Reader struct{ in *bufio.Reader }

func NewReader(r io.Reader) *Reader { return &Reader{in: bufio.NewReaderSize(r, maxFrame)} }

// Read returns the unavailable route on any framing or validation error.
func (r *Reader) Read() (Target, error) {
	data, err := r.in.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(data) > maxFrame {
		return Target{}, errors.New("route update too large")
	}
	if err != nil {
		return Target{}, err
	}
	var t Target
	if err := json.Unmarshal(data, &t); err != nil {
		return Target{}, err
	}
	if err := t.Validate(); err != nil {
		return Target{}, err
	}
	return t, nil
}
