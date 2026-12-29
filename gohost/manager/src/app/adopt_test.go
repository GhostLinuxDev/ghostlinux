package app

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
)

func inherited(active uint64, requests ...ipc.Request) *control {
	h := &control{children: make(map[uint64]*child)}
	h.boot.Active = active
	for i, q := range requests {
		p := ipc.Process{ID: uint64(i + 1), Spec: q.Spec(), Release: q.Release, Service: q.Service}
		h.boot.Processes = append(h.boot.Processes, p)
		h.add(p).inherited = true
	}
	return h
}

func TestAdoptApp(t *testing.T) {
	q := ipc.Request{Release: "v1"}
	for _, active := range []uint64{1, 2} {
		h := inherited(active, q, q)
		if match, stale := h.adopt(q, true, io.Discard); match != nil || stale != nil {
			t.Fatal("a fresh candidate claimed a running app")
		}
		match, stale := h.adopt(q, false, io.Discard)
		if match != h.children[active] || stale != nil || match.output != io.Discard {
			t.Fatal("did not reconnect to the active app")
		}
		unused := h.unclaimed(&deploy.Server{})
		if len(unused) != 1 || unused[0] == match {
			t.Fatal("only the other copy should stop")
		}
		if again, _ := h.adopt(q, false, io.Discard); again != nil {
			t.Fatal("adopted a process twice")
		}
	}
}

func TestAdoptAfterSelectionBeforeActivation(t *testing.T) {
	selected := ipc.Request{Release: "v2"}
	h := inherited(1, ipc.Request{Release: "v1"}, selected)
	match, stale := h.adopt(selected, false, io.Discard)
	if match != h.children[2] || stale != nil || len(h.unclaimed(&deploy.Server{})) != 0 {
		t.Fatal("manager should adopt v2 and leave retirement of v1 to init")
	}
	if old, _ := h.adopt(ipc.Request{Release: "v1"}, false, io.Discard); old != nil {
		t.Fatal("adopted the retiring app")
	}
}

func TestAdoptRequiresMatchingSpec(t *testing.T) {
	for _, changed := range []ipc.Request{
		{Release: "v1", Helpers: []string{"tool:v2"}},
		{Release: "v1", Config: []byte("new")},
		{Release: "v1", Volume: "data"},
	} {
		h := inherited(1, ipc.Request{Release: "v1"})
		if match, stale := h.adopt(changed, false, io.Discard); match != nil || stale != nil {
			t.Errorf("reused app after changing %+v", changed)
		}
	}
}

func TestAdoptService(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "db", "releases", "v1")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app"), nil, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "db", "selection"), []byte("v1\n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	store := &deploy.Server{Store: deploy.Store{App: "web", Services: &deploy.Services{Root: root}}}
	q := ipc.Request{Release: "v1", Service: "db"}
	h := inherited(0, q, ipc.Request{Release: "v1", Service: "removed"})
	if unused := h.unclaimed(store); len(unused) != 1 || unused[0].Service != "removed" {
		t.Fatal("cleanup should leave the selected service for its supervisor")
	}
	if match, stale := h.adopt(q, false, io.Discard); match != h.children[1] || stale != nil {
		t.Fatal("service was not available after cleanup")
	}

	h = inherited(0, q)
	q.Volume = "new"
	if match, stale := h.adopt(q, false, io.Discard); match != nil || stale != h.children[1] {
		t.Fatal("stale service must stop before its replacement starts")
	}
}
