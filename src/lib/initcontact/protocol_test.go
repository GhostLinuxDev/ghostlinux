package initcontact

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestFraming(t *testing.T) {
	var wire bytes.Buffer
	w := Writer{Out: &wire}
	body := []byte("binary\x00\n{}\n")
	if err := w.Send(Request{Op: OpInstall, KernelSize: len(body), InitramfsSize: 2}, body, []byte("fs")); err != nil {
		t.Fatal(err)
	}
	if err := w.Send(Request{Op: OpConfirm}); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReaderSize(&wire, 16)
	var q Request
	if err := Read(r, &q); err != nil || q.Op != OpInstall {
		t.Fatal(q, err)
	}
	got, fs, err := q.ReadImages(r)
	if err != nil || !bytes.Equal(got, body) || string(fs) != "fs" {
		t.Fatal(got, fs, err)
	}
	if err := Read(r, &q); err != nil || q.Op != OpConfirm {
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

func TestInstallFraming(t *testing.T) {
	var wire bytes.Buffer
	w := Writer{Out: &wire}
	q := Request{Op: OpInstall, KernelSize: 2, InitramfsSize: 2}
	for _, req := range []Request{q, {Op: OpInstall, KernelSize: MaxImage + 1, InitramfsSize: 1}, {Op: OpBoot}} {
		if err := w.Send(req, []byte("a"), []byte("b")); !errors.Is(err, ErrImageFrame) || wire.Len() != 0 {
			t.Fatalf("malformed payload reached pipe: %v", err)
		}
	}
	for _, body := range []string{"k", "kki"} {
		_, _, err := q.ReadImages(strings.NewReader(body))
		if !errors.Is(err, ErrImageFrame) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated %q: %v", body, err)
		}
	}
}
