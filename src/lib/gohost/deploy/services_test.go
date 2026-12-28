package deploy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/logbuffer"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// fakeService records what the deploy API asks of a service.
type fakeService struct {
	logs    *logbuffer.Buffer
	mu      sync.Mutex
	started []string
	stopped bool
	// fail makes activations fail.
	fail error
}

func (f *fakeService) Start(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, id)
	return nil
}

func (f *fakeService) Activate(id string, _ time.Duration, persist func() error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.logs != nil {
		fmt.Fprintln(f.logs.Writer("agent: "), "service line")
	}
	if f.fail != nil {
		return f.fail
	}
	f.started = append(f.started, id)
	return persist()
}

func (f *fakeService) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = true
}

func (f *fakeService) Restarts() uint64 { return 0 }

// manifestFor returns a release's manifest and ID.
func manifestFor(app, kind string, binary []byte) ([]byte, string) {
	sum := sha256.Sum256(binary)
	id := hex.EncodeToString(sum[:])
	kindField := ""
	if kind != "" {
		kindField = fmt.Sprintf(`"kind":%q,`, kind)
	}
	return []byte(fmt.Sprintf(`{"schema":1,"app":%q,%s"sha256":%q,"size":%d}`, app, kindField, id, len(binary))), id
}

// uploadRequest returns a multipart upload of a release signed by testKey.
func uploadRequest(t *testing.T, path string, binary, manifest []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, field := range []struct {
		name string
		data []byte
	}{{"app", binary}, {"manifest", manifest}, {"signature", ed25519.Sign(testKey, manifest)}} {
		part, err := writer.CreateFormFile(field.name, field.name)
		if err != nil {
			t.Fatal(err)
		}
		part.Write(field.data)
	}
	writer.Close()
	r := httptest.NewRequest(http.MethodPut, path, &body)
	r.Header.Set("Content-Type", writer.FormDataContentType())
	return r
}

// serviceNode returns a set-up node whose services are fakes.
func serviceNode(t *testing.T) (*Server, http.Handler, map[string]*fakeService) {
	t.Helper()
	fakes := map[string]*fakeService{}
	services := &Services{
		Root:    filepath.Join(t.TempDir(), "services"),
		Keyring: testKeyring(t, testPublic),
		New: func(name, _ string, logs *logbuffer.Buffer) Service {
			fake := &fakeService{logs: logs}
			fakes[name] = fake
			return fake
		},
	}
	err := os.MkdirAll(services.Root, 0755)
	if err != nil {
		t.Fatal(err)
	}
	node := &Server{Root: brokenStore(t, goodRelease+"\n\n"), App: "demo", Keyring: services.Keyring,
		Activate: succeed, Services: services}
	return node, node.Handler(), fakes
}

// serviceIntent returns a signed intent for the service's current one-time value.
func serviceIntent(t *testing.T, handler http.Handler, name string, request intent.Intent) string {
	t.Helper()
	w := call(t, handler, http.MethodGet, "/v1/services/"+name+"/status", "")
	var status struct {
		Nonce string `json:"nonce"`
	}
	err := json.Unmarshal(w.Body.Bytes(), &status)
	if err != nil || status.Nonce == "" {
		t.Fatalf("service status has no one-time value: %d %s", w.Code, w.Body)
	}
	request.Nonce = status.Nonce
	request.Config = intent.ConfigHash(nil)
	return signedBody(t, testKey, request)
}

func TestServiceDeployAndRemove(t *testing.T) {
	node, handler, fakes := serviceNode(t)
	binary := []byte("the agent")
	base := "/v1/services/agent"
	empty := call(t, handler, http.MethodGet, base+"/status", "")
	if empty.Code != http.StatusOK || !strings.Contains(empty.Body.String(), `"releases":[]`) {
		t.Fatalf("empty service status: %d %s", empty.Code, empty.Body)
	}

	// An app release cannot be uploaded as a service.
	appManifest, id := manifestFor("agent", "", binary)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, uploadRequest(t, base+"/releases/"+id, binary, appManifest))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("app release as a service: %d %s", w.Code, w.Body)
	}
	manifest, _ := manifestFor("agent", KindService, binary)
	// Nor can a service release be uploaded as the app, even under its name.
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, uploadRequest(t, "/v1/releases/"+id, binary, manifest))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("service release as the app: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, uploadRequest(t, base+"/releases/"+id, binary, manifest))
	if w.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	w = call(t, handler, http.MethodGet, base+"/status", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"releases":["`+id+`"]`) {
		t.Fatalf("uploaded service missing from status: %d %s", w.Code, w.Body)
	}
	w = call(t, handler, http.MethodGet, base+"/releases", "")
	if !strings.Contains(w.Body.String(), id) {
		t.Fatalf("releases: %d %s", w.Code, w.Body)
	}

	activate := base + "/releases/" + id + "/activate"
	valid := intent.Intent{App: "agent", Kind: KindService, Release: id, HealthTimeout: "1s"}
	appKind, withHealth, longSettle, removal := valid, valid, valid, valid
	appKind.Kind = ""
	withHealth.HealthPath = "/health"
	longSettle.HealthTimeout = "2m"
	removal.Remove = true
	for _, test := range []struct {
		name    string
		request intent.Intent
		want    int
	}{
		{"app intent", appKind, http.StatusForbidden},
		{"health path", withHealth, http.StatusBadRequest},
		{"long settle", longSettle, http.StatusBadRequest},
		{"removal", removal, http.StatusForbidden},
	} {
		w = call(t, handler, http.MethodPost, activate, serviceIntent(t, handler, "agent", test.request))
		if w.Code != test.want {
			t.Errorf("%s: %d %s, want %d", test.name, w.Code, w.Body, test.want)
		}
	}
	// A service intent does not activate the app.
	w = call(t, handler, http.MethodPost, "/v1/releases/"+newRelease+"/activate", signedBody(t, testKey,
		intent.Intent{App: "demo", Kind: KindService, Release: newRelease, Config: intent.ConfigHash(nil), Nonce: statusNonce(t, node)}))
	if w.Code != http.StatusForbidden {
		t.Fatalf("service intent for the app: %d %s", w.Code, w.Body)
	}

	w = call(t, handler, http.MethodPost, activate, serviceIntent(t, handler, "agent", valid))
	if w.Code != http.StatusAccepted {
		t.Fatalf("activate: %d %s", w.Code, w.Body)
	}
	serviceStatus := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = base + "/status"
		handler.ServeHTTP(w, r)
	})
	status := settled(t, serviceStatus)
	assertHistory(t, status.Logs, "GoHost service agent "+id[:12]+": upload verified and stored", "activation started", "agent: service line", "activation succeeded")
	if status.Restarts == nil || status.Current != id || len(fakes["agent"].started) != 1 {
		t.Fatalf("after activation: %+v, started %q", status, fakes["agent"].started)
	}
	w = call(t, handler, http.MethodGet, "/v1/status", "")
	if !strings.Contains(w.Body.String(), `"services":{"agent":"`+id+`"}`) {
		t.Fatalf("node status does not name the service: %s", w.Body)
	}

	// Removal needs an intent that asks for it.
	w = call(t, handler, http.MethodDelete, base, serviceIntent(t, handler, "agent", valid))
	if w.Code != http.StatusForbidden || fakes["agent"].stopped {
		t.Fatalf("removal without asking: %d %s", w.Code, w.Body)
	}
	removal.Release, removal.HealthTimeout = "", ""
	w = call(t, handler, http.MethodDelete, base, serviceIntent(t, handler, "agent", removal))
	if w.Code != http.StatusOK || !fakes["agent"].stopped {
		t.Fatalf("removal: %d %s", w.Code, w.Body)
	}
	_, err := os.Stat(filepath.Join(node.Services.Root, "agent"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("store left after removal: %v", err)
	}
	w = call(t, handler, http.MethodGet, "/v1/status", "")
	if !strings.Contains(w.Body.String(), `"services":{}`) {
		t.Fatalf("node status after removal: %s", w.Body)
	}
}

func TestFailedServiceActivationKeepsSelection(t *testing.T) {
	node, handler, fakes := serviceNode(t)
	binary := []byte("the agent")
	manifest, id := manifestFor("agent", KindService, binary)
	base := "/v1/services/agent"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, uploadRequest(t, base+"/releases/"+id, binary, manifest))
	if w.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	fakes["agent"].fail = errors.New("exited after 1s")
	w = call(t, handler, http.MethodPost, base+"/releases/"+id+"/activate",
		serviceIntent(t, handler, "agent", intent.Intent{App: "agent", Kind: KindService, Release: id, HealthTimeout: "1s"}))
	if w.Code != http.StatusAccepted {
		t.Fatalf("activate: %d %s", w.Code, w.Body)
	}
	status := settled(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = base + "/status"
		handler.ServeHTTP(w, r)
	}))
	assertHistory(t, status.Logs, "activation started", "activation failed: exited after 1s")
	if status.Current != "" || status.Activation.State != "rolled_back" || !strings.Contains(status.Activation.Error, "exited") {
		t.Fatalf("after a failed activation: %+v", status)
	}
	_, err := os.Stat(filepath.Join(node.Services.Root, "agent", "selection"))
	if err == nil {
		t.Fatal("a failed activation saved a selection")
	}
}

func TestServicesNeedSettings(t *testing.T) {
	services := &Services{Root: t.TempDir(), Keyring: testKeyring(t), New: func(string, string, *logbuffer.Buffer) Service { return &fakeService{} }}
	node := &Server{Root: brokenStore(t, goodRelease+"\n\n"), Keyring: services.Keyring, Services: services}
	w := call(t, node.Handler(), http.MethodGet, "/v1/services/agent/status", "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "not_set_up") {
		t.Fatalf("service on a node with no settings: %d %s", w.Code, w.Body)
	}
}

func TestServiceListBeforeBoot(t *testing.T) {
	node, handler, _ := serviceNode(t)
	id := storedRelease(t, filepath.Join(node.Services.Root, "agent"), "agent", testKey, []byte("agent"))
	w := call(t, handler, http.MethodGet, "/v1/services/agent/releases", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), id) || len(node.Services.stores) != 0 {
		t.Fatalf("list before boot: %d %s, stores %d", w.Code, w.Body, len(node.Services.stores))
	}
}

func TestServicesBoot(t *testing.T) {
	root := t.TempDir()
	key := testKey
	id := storedRelease(t, filepath.Join(root, "agent"), "agent", key, []byte("agent"))
	write(t, filepath.Join(root, "agent", "selection"), []byte(id+"\n\n"))
	// A store with no selection, as a first upload leaves it, starts nothing.
	err := os.MkdirAll(filepath.Join(root, "idle", "releases"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	fakes := map[string]*fakeService{}
	services := &Services{Root: root, Keyring: testKeyring(t, testPublic), New: func(name, _ string, _ *logbuffer.Buffer) Service {
		fakes[name] = &fakeService{}
		return fakes[name]
	}}
	services.Boot()
	if len(fakes) != 2 || len(fakes["agent"].started) != 1 || fakes["agent"].started[0] != id || len(fakes["idle"].started) != 0 {
		t.Fatalf("boot started %+v", fakes)
	}
	running, _ := services.current()
	if len(running) != 1 || running["agent"] != id {
		t.Fatalf("running after boot: %v", running)
	}
}

func TestVerifyServiceKind(t *testing.T) {
	root := t.TempDir()
	ring := testKeyring(t, testPublic)
	// storedRelease writes a manifest with no kind, which is an app's.
	id := storedRelease(t, root, "agent", testKey, []byte("agent"))
	err := Trust{App: "agent", Kind: KindService, Keyring: ring}.Verify(root, id)
	check(t, err, "its kind")
	err = Trust{App: "agent", Keyring: ring}.Verify(root, id)
	check(t, err, "")
}

func TestServiceKeepsTwoReleases(t *testing.T) {
	node, handler, _ := serviceNode(t)
	base := "/v1/services/agent"
	releases := filepath.Join(node.Services.Root, "agent", "releases")
	deploy := func(binary string) string {
		t.Helper()
		manifest, id := manifestFor("agent", KindService, []byte(binary))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, uploadRequest(t, base+"/releases/"+id, []byte(binary), manifest))
		if w.Code != http.StatusCreated {
			t.Fatalf("upload %s: %d %s", binary, w.Code, w.Body)
		}
		w = call(t, handler, http.MethodPost, base+"/releases/"+id+"/activate",
			serviceIntent(t, handler, "agent", intent.Intent{App: "agent", Kind: KindService, Release: id, HealthTimeout: "1s"}))
		if w.Code != http.StatusAccepted {
			t.Fatalf("activate %s: %d %s", binary, w.Code, w.Body)
		}
		settled(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.URL.Path = base + "/status"
			handler.ServeHTTP(w, r)
		}))
		return id
	}
	stored := func() []string {
		t.Helper()
		entries, err := os.ReadDir(releases)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		return names
	}
	deploy("one")
	second := deploy("two")
	// Live and previous are both kept until the next upload.
	if len(stored()) != 2 {
		t.Fatalf("after two deploys: %q", stored())
	}
	binary := []byte("three")
	manifest, third := manifestFor("agent", KindService, binary)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, uploadRequest(t, base+"/releases/"+third, binary, manifest))
	if w.Code != http.StatusCreated {
		t.Fatalf("third upload: %d %s", w.Code, w.Body)
	}
	got := stored()
	if len(got) != 2 || !slicesHave(got, second) || !slicesHave(got, third) {
		t.Fatalf("after a third upload: %q, want the live release and the upload", got)
	}
	selection, err := os.ReadFile(filepath.Join(node.Services.Root, "agent", "selection"))
	if err != nil || string(selection) != second+"\n\n" {
		t.Fatalf("selection names a deleted release: %q %v", selection, err)
	}
}

func slicesHave(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func TestEmptyServiceStoresAreLimited(t *testing.T) {
	node, handler, _ := serviceNode(t)
	services := node.Services
	remembered := func(name string) bool {
		services.mu.Lock()
		defer services.mu.Unlock()
		return services.stores[name] != nil
	}
	count := func() int {
		services.mu.Lock()
		defer services.mu.Unlock()
		return len(services.stores)
	}
	upload := func(name string) (string, int) {
		t.Helper()
		binary := []byte("the " + name)
		manifest, id := manifestFor(name, KindService, binary)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, uploadRequest(t, "/v1/services/"+name+"/releases/"+id, binary, manifest))
		return id, w.Code
	}
	madeUp := func(from, to int) {
		t.Helper()
		for i := from; i < to; i++ {
			w := call(t, handler, http.MethodGet, fmt.Sprintf("/v1/services/made-up-%d/status", i), "")
			if w.Code != http.StatusOK {
				t.Fatalf("status of a made-up service: %d %s", w.Code, w.Body)
			}
		}
	}

	w := call(t, handler, http.MethodGet, "/v1/services/unknown/releases?kind=helper", "")
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"releases":[]}` || count() != 0 {
		t.Fatalf("listing unknown helper: %d %s, %d stores", w.Code, w.Body, count())
	}
	_, code := upload("agent")
	if code != http.StatusCreated {
		t.Fatalf("upload: %d", code)
	}
	madeUp(0, 3*maxEmptyStores)
	if count() != 1+maxEmptyStores {
		t.Fatalf("%d stores remembered, want the one with a release and %d empty", count(), maxEmptyStores)
	}
	// The oldest empty stores went, and the one with a release stayed.
	if !remembered("agent") || remembered("made-up-0") || !remembered(fmt.Sprintf("made-up-%d", 3*maxEmptyStores-1)) {
		t.Fatal("the wrong stores were forgotten")
	}

	// A few unrelated requests must preserve the first deploy's nonce.
	activate := func(name, id, signed string) int {
		return call(t, handler, http.MethodPost, "/v1/services/"+name+"/releases/"+id+"/activate", signed).Code
	}
	request := intent.Intent{App: "first", Kind: KindService, HealthTimeout: "1s"}
	binary := []byte("the first")
	_, request.Release = manifestFor("first", KindService, binary)
	signed := serviceIntent(t, handler, "first", request)
	madeUp(100, 100+maxEmptyStores-1)
	id, code := upload("first")
	if code != http.StatusCreated {
		t.Fatalf("upload: %d", code)
	}
	if got := activate("first", id, signed); got != http.StatusAccepted {
		t.Fatalf("activation after a few other names: %d", got)
	}

	// Eviction invalidates the pending deploy's nonce.
	request.App = "second"
	_, request.Release = manifestFor("second", KindService, []byte("the second"))
	signed = serviceIntent(t, handler, "second", request)
	madeUp(200, 200+maxEmptyStores)
	id, code = upload("second")
	if code != http.StatusCreated {
		t.Fatalf("upload: %d", code)
	}
	if got := activate("second", id, signed); got != http.StatusForbidden {
		t.Fatalf("activation with a forgotten one-time value: %d", got)
	}
	if got := activate("second", id, serviceIntent(t, handler, "second", request)); got != http.StatusAccepted {
		t.Fatalf("activation run again: %d", got)
	}
	if !remembered("agent") || !remembered("first") || !remembered("second") || count() > 3+maxEmptyStores {
		t.Fatalf("%d stores remembered, and a service with a release may be missing", count())
	}
	// Wait for activation before test cleanup removes the store.
	for _, name := range []string{"first", "second"} {
		deadline := time.Now().Add(time.Second)
		for {
			var status reply
			w := call(t, handler, http.MethodGet, "/v1/services/"+name+"/status", "")
			err := json.Unmarshal(w.Body.Bytes(), &status)
			if err != nil {
				t.Fatal(err)
			}
			if status.Activation.State != "activating" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("activation of %s did not finish", name)
			}
			time.Sleep(time.Millisecond)
		}
	}
}

func TestInFlightServiceCannotBeReplaced(t *testing.T) {
	node, handler, _ := serviceNode(t)
	s := node.Services
	store, err := s.acquire("worker", KindService, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.release(store)
	for i := 0; i <= maxEmptyStores; i++ {
		w := call(t, handler, http.MethodGet, fmt.Sprintf("/v1/services/temp-%d/status", i), "")
		if w.Code != 200 {
			t.Fatal(w.Body)
		}
	}
	if s.stores["worker"] != store {
		t.Fatal("forgot a store with a request in progress")
	}
	if _, err := s.acquire("worker", KindHelper, true); !errors.Is(err, errOtherKind) {
		t.Fatalf("changed kind while in use: %v", err)
	}
}

// Block name reuse during removal without delaying unrelated status requests.
type blockingService struct {
	fakeService
	stopping chan struct{}
	resume   chan struct{}
}

func (b *blockingService) Stop() {
	close(b.stopping)
	<-b.resume
}

func TestRemoveDoesNotBlockRegistry(t *testing.T) {
	node, handler, _ := serviceNode(t)
	b := &blockingService{stopping: make(chan struct{}), resume: make(chan struct{})}
	unblock := sync.OnceFunc(func() { close(b.resume) })
	defer unblock()
	node.Services.New = func(name, kind string, _ *logbuffer.Buffer) Service { return b }
	body := serviceIntent(t, handler, "agent", intent.Intent{App: "agent", Kind: KindService, Remove: true})
	done := make(chan *httptest.ResponseRecorder, 1)
	req := asClient(httptest.NewRequest("DELETE", "/v1/services/agent", strings.NewReader(body)), testKey)
	go func() {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		done <- w
	}()
	select {
	case <-b.stopping:
	case w := <-done:
		t.Fatalf("removal failed: %s", w.Body)
	case <-time.After(time.Second):
		t.Fatal("stop did not start")
	}
	if !node.Services.mu.TryLock() {
		t.Fatal("stop holds registry lock")
	}
	node.Services.mu.Unlock()
	for path, want := range map[string]int{"/v1/services/agent/status": 409, "/v1/services/other/status": 200} {
		w := call(t, handler, "GET", path, "")
		if w.Code != want {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	unblock()
	select {
	case w := <-done:
		if w.Code != 200 {
			t.Fatal(w.Body)
		}
	case <-time.After(time.Second):
		t.Fatal("removal did not finish")
	}
}

func TestVolumeSpaceOutsideStoreLock(t *testing.T) {
	node, handler, _ := serviceNode(t)
	write(t, filepath.Join(node.Root, volumeFile), []byte("data"))
	called := false
	node.VolumeSpace = func(name string) (int64, int64, bool) {
		called = true
		if !node.mu.TryLock() {
			t.Fatal("volume query holds store lock")
		}
		node.mu.Unlock()
		return 100, 80, true
	}
	w := call(t, handler, "GET", "/v1/status", "")
	if !called || w.Code != 200 || !strings.Contains(w.Body.String(), `"free":80`) {
		t.Fatal(w.Body)
	}
}

// Match lifecycle messages in order, allowing process output between them.
func assertHistory(t *testing.T, lines []string, want ...string) {
	t.Helper()
	for _, line := range lines {
		if len(want) > 0 && strings.Contains(line, want[0]) {
			want = want[1:]
		}
	}
	if len(want) > 0 {
		t.Fatalf("missing %q in %q", want[0], lines)
	}
}
