package deploy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

func helperNode(t *testing.T) (*Server, http.Handler, *int) {
	t.Helper()
	ring := testKeyring(t, testPublic)
	changed := new(int)
	services := &Services{Root: filepath.Join(t.TempDir(), "services"), Keyring: ring}
	services.New = func(name, kind string, _ *logbuffer.Buffer) Service {
		if kind != KindHelper {
			return &fakeService{}
		}
		trust := Trust{App: name, Kind: KindHelper, Keyring: ring}
		return NewHelper(filepath.Join(services.Root, name), trust, func(_, _ string, persist func() error) error {
			*changed++
			return persist()
		})
	}
	err := os.MkdirAll(services.Root, 0755)
	if err != nil {
		t.Fatal(err)
	}
	node := &Server{Root: brokenStore(t, goodRelease+"\n\n"), App: "demo", Keyring: ring, Activate: succeed, Services: services}
	return node, node.Handler(), changed
}

func manifestWithHelpers(app, kind string, binary []byte, helpers ...string) ([]byte, string) {
	sum := sha256.Sum256(binary)
	id := hex.EncodeToString(sum[:])
	manifest := map[string]any{"schema": 1, "app": app, "sha256": id, "size": len(binary), "helpers": helpers}
	if kind != "" {
		manifest["kind"] = kind
	}
	// Marshalling a map of these values cannot fail.
	data, _ := json.Marshal(manifest)
	return data, id
}

// helperIntent returns a signed intent for the helper's current one-time value.
func helperIntent(t *testing.T, handler http.Handler, name string, request intent.Intent) string {
	t.Helper()
	w := call(t, handler, http.MethodGet, "/v1/services/"+name+"/status?kind=helper", "")
	var status struct {
		Nonce string `json:"nonce"`
	}
	err := json.Unmarshal(w.Body.Bytes(), &status)
	if err != nil || status.Nonce == "" {
		t.Fatalf("helper status has no one-time value: %d %s", w.Code, w.Body)
	}
	request.Nonce = status.Nonce
	request.Config = intent.ConfigHash(nil)
	return signedBody(t, testKey, request)
}

func TestHelperDeployAndRemove(t *testing.T) {
	node, handler, changed := helperNode(t)
	upload := func(path string, binary, manifest []byte) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, uploadRequest(t, path, binary, manifest))
		return w
	}
	app := []byte("the app")
	appManifest, appID := manifestWithHelpers("demo", "", app, "git")

	// An app release that lists a helper the node lacks is refused by name.
	w := upload("/v1/releases/"+appID, app, appManifest)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "helper git") {
		t.Fatalf("app release with a missing helper: %d %s", w.Code, w.Body)
	}

	binary := []byte("git itself")
	base := "/v1/services/git"
	asHelper := "?kind=helper"
	manifest, id := manifestFor("git", KindHelper, binary)
	// A service's release is no helper, and a helper lists no helpers.
	serviceManifest, _ := manifestFor("git", KindService, binary)
	nested, _ := manifestWithHelpers("git", KindHelper, binary, "other")
	for name, wrong := range map[string][]byte{"service release": serviceManifest, "helper with helpers": nested} {
		w = upload(base+"/releases/"+id+asHelper, binary, wrong)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s as a helper: %d %s", name, w.Code, w.Body)
		}
	}
	w = upload(base+"/releases/"+id+asHelper, binary, manifest)
	if w.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	// Uploaded and not yet selected, it is not there for an app to list.
	w = upload("/v1/releases/"+appID, app, appManifest)
	if w.Code != http.StatusConflict {
		t.Fatalf("app release with an unselected helper: %d %s", w.Code, w.Body)
	}

	// Stored kind reserves the name and supplies the default.
	w = call(t, handler, http.MethodGet, base+"/status?kind=service", "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "other_kind") {
		t.Fatalf("a helper's store asked for as a service: %d %s", w.Code, w.Body)
	}
	w = call(t, handler, http.MethodGet, base+"/status?kind=tool", "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("an unknown kind: %d %s", w.Code, w.Body)
	}
	activate := base + "/releases/" + id + "/activate"
	valid := intent.Intent{App: "git", Kind: KindHelper, Release: id, HealthTimeout: "1s"}
	asService := valid
	asService.Kind = KindService
	w = call(t, handler, http.MethodPost, activate, helperIntent(t, handler, "git", asService))
	if w.Code != http.StatusForbidden {
		t.Fatalf("service intent for a helper: %d %s", w.Code, w.Body)
	}
	w = call(t, handler, http.MethodPost, activate, helperIntent(t, handler, "git", valid))
	if w.Code != http.StatusAccepted {
		t.Fatalf("activate: %d %s", w.Code, w.Body)
	}
	helperStatus := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = base + "/status"
		handler.ServeHTTP(w, r)
	})
	status := settled(t, helperStatus)
	if status.Current != id || *changed != 1 {
		t.Fatalf("after activation: %+v, changed %d times", status, *changed)
	}
	// A helper reports release history without a supervised process.
	if status.Kind != KindHelper || status.Restarts != nil || len(status.Releases) != 1 || status.Releases[0] != id {
		t.Fatalf("helper status: %+v", status)
	}
	assertHistory(t, status.Logs, "upload rejected", "GoHost helper git "+id[:12]+": upload verified and stored", "activation started", "activation succeeded")
	w = call(t, handler, http.MethodGet, "/v1/status", "")
	if !strings.Contains(w.Body.String(), `"helpers":{"git":"`+id+`"}`) || !strings.Contains(w.Body.String(), `"services":{}`) {
		t.Fatalf("node status does not list the helper: %s", w.Body)
	}

	// After a restart the store is a helper's again, from what is on the disk.
	rebooted := &Services{Root: node.Services.Root, Keyring: node.Keyring, New: node.Services.New}
	rebooted.Boot()
	assertHistory(t, rebooted.stores["git"].server.Logs.Lines(), "verified at boot")
	servicesRunning, helpersRunning := rebooted.current()
	if helpersRunning["git"] != id || len(servicesRunning) != 0 || *changed != 1 {
		t.Fatalf("after a restart: helpers %v, services %v, changed %d times",
			helpersRunning, servicesRunning, *changed)
	}

	w = upload("/v1/releases/"+appID, app, appManifest)
	if w.Code != http.StatusCreated {
		t.Fatalf("app release with its helper: %d %s", w.Code, w.Body)
	}
	release, err := Trust{App: "demo", Keyring: node.Keyring}.Release(node.Root, appID)
	listed := release.Helpers
	if err != nil || fmt.Sprint(listed) != "[git]" {
		t.Fatalf("the release's helpers: %v, %v", listed, err)
	}
	// The live app owns its verified dependencies even if the manifest disappears.
	if err := os.Remove(filepath.Join(node.Root, "releases", appID, "manifest.json")); err != nil {
		t.Fatal(err)
	}
	node.Services.RemoveHelper = func(name string, remove func() error) error {
		if name == listed[0] {
			return ErrHelperInUse
		}
		return remove()
	}
	removal := intent.Intent{App: "git", Kind: KindHelper, Remove: true}
	w = call(t, handler, http.MethodDelete, base, helperIntent(t, handler, "git", removal))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "helper_in_use") {
		t.Fatalf("remove a helper in use: %d %s", w.Code, w.Body)
	}
	node.Services.RemoveHelper = func(_ string, remove func() error) error { return remove() }
	w = call(t, handler, http.MethodDelete, base, helperIntent(t, handler, "git", removal))
	if w.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	_, err = os.Stat(filepath.Join(node.Services.Root, "git"))
	if !os.IsNotExist(err) {
		t.Fatalf("the helper's store is still there: %v", err)
	}
	if *changed != 1 {
		t.Fatalf("a removal is no new release: changed %d times", *changed)
	}
}

// A helper's release that changed on the disk is not selected.
func TestHelperActivationChecksTheRelease(t *testing.T) {
	ring := testKeyring(t, testPublic)
	root := t.TempDir()
	binary := []byte("git itself")
	manifest, id := manifestFor("git", KindHelper, binary)
	dir := filepath.Join(root, "releases", id)
	err := os.MkdirAll(dir, 0755)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"app": binary, "manifest.json": manifest, "manifest.sig": ed25519.Sign(testKey, manifest)}
	for name, data := range files {
		err = os.WriteFile(filepath.Join(dir, name), data, 0755)
		if err != nil {
			t.Fatal(err)
		}
	}
	saved, changed := 0, 0
	run := NewHelper(root, Trust{App: "git", Kind: KindHelper, Keyring: ring}, func(_, _ string, persist func() error) error {
		changed++
		return persist()
	})
	persist := func() error {
		saved++
		return nil
	}
	err = run.Activate(id, 0, persist)
	if err != nil || saved != 1 || changed != 1 {
		t.Fatalf("activate: %v, saved %d, changed %d", err, saved, changed)
	}
	err = os.WriteFile(filepath.Join(dir, "app"), []byte("something else"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	err = run.Activate(id, 0, persist)
	if err == nil || saved != 1 || changed != 1 {
		t.Fatalf("a changed release: %v, saved %d, changed %d", err, saved, changed)
	}
	err = run.Start(id)
	if err == nil {
		t.Fatal("a changed release passed its check at boot")
	}
}

func TestHelperRollbackHistory(t *testing.T) {
	node, handler, _ := helperNode(t)
	const base = "/v1/services/git"
	status := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = base + "/status"
		handler.ServeHTTP(w, r)
	})
	selectRelease := func(path, id string) reply {
		t.Helper()
		body := helperIntent(t, handler, "git", intent.Intent{App: "git", Kind: KindHelper, Release: id, HealthTimeout: "1s"})
		w := call(t, handler, http.MethodPost, base+path, body)
		if w.Code != http.StatusAccepted {
			t.Fatalf("select: %d %s", w.Code, w.Body)
		}
		return settled(t, status)
	}
	deploy := func(binary []byte) string {
		t.Helper()
		manifest, id := manifestFor("git", KindHelper, binary)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, uploadRequest(t, base+"/releases/"+id+"?kind=helper", binary, manifest))
		if w.Code != http.StatusCreated {
			t.Fatalf("upload: %d %s", w.Code, w.Body)
		}
		if got := selectRelease("/releases/"+id+"/activate", id); got.Current != id {
			t.Fatalf("activate: %+v", got)
		}
		return id
	}
	first := deploy([]byte("first"))
	second := deploy([]byte("second"))
	rolled := selectRelease("/releases/"+first+"/activate", first)
	if rolled.Current != first || rolled.Previous != second {
		t.Fatalf("rollback: %+v", rolled)
	}
	assertHistory(t, rolled.Logs, second[:12]+": activation succeeded", first[:12]+": rollback started", first[:12]+": rollback succeeded")

	// Reverify even a previously selected helper. A corrupt target must stay inactive.
	write(t, filepath.Join(node.Services.Root, "git", "releases", second, "app"), []byte("changed"))
	// Older clients still use the separate rollback route.
	failed := selectRelease("/rollback", second)
	if failed.Current != first || failed.Activation.State != "rolled_back" {
		t.Fatalf("failed rollback: %+v", failed)
	}
	assertHistory(t, failed.Logs, second[:12]+": rollback started", second[:12]+": rollback failed: verify release")
}
