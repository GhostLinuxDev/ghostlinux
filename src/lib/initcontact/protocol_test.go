package initcontact

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestFraming(t *testing.T) {
	var wire bytes.Buffer
	w := Writer{Out: &wire}
	body := []byte("binary\x00\n{}\n")
	if err := w.Send(Request{Op: "install", KernelSize: len(body)}, body); err != nil {
		t.Fatal(err)
	}
	if err := w.Send(Request{Op: "confirm"}); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReaderSize(&wire, 16)
	var q Request
	if err := Read(r, &q); err != nil || q.Op != "install" {
		t.Fatal(q, err)
	}
	got := make([]byte, q.KernelSize)
	if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, body) {
		t.Fatal(got, err)
	}
	if err := Read(r, &q); err != nil || q.Op != "confirm" {
		t.Fatal(q, err)
	}
}

func TestRejectInvalidFrame(t *testing.T) {
	for _, s := range []string{"{}", "{\n", strings.Repeat(" ", MaxMessage) + "{}\n"} {
		if err := Read(bufio.NewReader(strings.NewReader(s)), &Request{}); err == nil {
			t.Fatal("accepted invalid frame")
		}
	}
	var wire bytes.Buffer
	w := Writer{Out: &wire}
	if err := w.Send(Request{Data: make([]byte, MaxMessage)}); err == nil || wire.Len() != 0 {
		t.Fatal("sent oversize frame")
	}
}
