package deploy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

func TestOutboundPortsApplyWithActivation(t *testing.T) {
	root := brokenStore(t, goodRelease+"\n\n")
	var activated [][]int
	var activateErr error
	s := &Server{Root: root, App: "demo", Keys: []ed25519.PublicKey{testKey.Public().(ed25519.PublicKey)}, Activate: func(id, _ string, _ time.Duration, persist func() error) error {
		// A candidate gets the ports its intent named.
		ports, err := OutboundPorts(root, true)
		if err != nil {
			t.Errorf("candidate ports: %v", err)
		}
		activated = append(activated, ports)
		if activateErr != nil {
			return activateErr
		}
		return persist()
	}}
	handler := s.Handler()
	activate := func(id string, want int, ports ...int) {
		t.Helper()
		nonce := statusNonce(t, s)
		body := signedBody(t, testKey, intent.Intent{App: "demo", Release: id, Config: intent.ConfigHash(nil), Nonce: nonce,
			HealthPath: "/health", HealthTimeout: "1s", OutboundPorts: ports})
		w := call(t, handler, http.MethodPost, "/v1/releases/"+id+"/activate", body)
		if w.Code != want {
			t.Fatalf("activate with ports %v: %d %s", ports, w.Code, w.Body)
		}
		settled(t, handler)
	}
	running := func() []int {
		t.Helper()
		ports, err := OutboundPorts(root, false)
		if err != nil {
			t.Fatal(err)
		}
		return ports
	}

	if len(running()) != 0 {
		t.Fatal("a new store allows outbound ports")
	}
	// The running release restarts to take a new list.
	activate(goodRelease, http.StatusAccepted, 443, 5432)
	if len(activated) != 1 || !slices.Equal(activated[0], []int{443, 5432}) || !slices.Equal(running(), []int{443, 5432}) || s.portsPending() {
		t.Fatalf("after a first list: activated %v, running %v", activated, running())
	}
	info, err := os.Stat(filepath.Join(root, portsFile))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("stored ports mode: %v %v", info, err)
	}
	// The same list again changes nothing.
	activate(goodRelease, http.StatusAccepted, 443, 5432)
	if len(activated) != 1 {
		t.Fatalf("activated again without a change: %v", activated)
	}
	// The status reports what the running release may connect to.
	var status struct {
		Ports []int `json:"outbound_ports"`
		Disk  disk  `json:"disk"`
	}
	w := call(t, handler, http.MethodGet, "/v1/status", "")
	err = json.Unmarshal(w.Body.Bytes(), &status)
	if err != nil || !slices.Equal(status.Ports, []int{443, 5432}) {
		t.Fatalf("status ports: %v %v", status.Ports, err)
	}
	if status.Disk.Size <= 0 || status.Disk.Free <= 0 || status.Disk.Free > status.Disk.Size {
		t.Fatalf("status disk: %+v", status.Disk)
	}

	// A release that fails with a new list leaves the running one its own.
	activateErr = errors.New("unhealthy")
	activate(goodRelease, http.StatusAccepted, 443)
	if len(activated) != 2 || !slices.Equal(activated[1], []int{443}) || !slices.Equal(running(), []int{443, 5432}) || s.portsPending() {
		t.Fatalf("after a failed activation: activated %v, running %v, pending %v", activated, running(), s.portsPending())
	}

	// An intent with no ports takes them all away.
	activateErr = nil
	activate(goodRelease, http.StatusAccepted)
	if len(activated) != 3 || len(activated[2]) != 0 || len(running()) != 0 {
		t.Fatalf("after an empty list: activated %v, running %v", activated, running())
	}

	// Lists the host will not take.
	activate(goodRelease, http.StatusBadRequest, 5432, 443)
	activate(goodRelease, http.StatusBadRequest, 0)
	activate(goodRelease, http.StatusBadRequest, 70000)
	if len(activated) != 3 {
		t.Fatalf("an invalid list was activated: %v", activated)
	}

	// A list that cannot be read stops a release starting.
	err = os.WriteFile(filepath.Join(root, portsFile), []byte("[70000]"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = OutboundPorts(root, false)
	if err == nil {
		t.Fatal("an invalid stored list was accepted")
	}
}
