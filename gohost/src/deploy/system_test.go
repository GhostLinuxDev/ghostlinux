package deploy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
)

// initramfs returns a file that passes for a boot file, with content.
func initramfs(content string) []byte {
	return append([]byte{0x1f, 0x8b}, content...)
}

// bzImage returns a file that passes for a kernel, with content.
func bzImage(content string) []byte {
	data := make([]byte, 0x400)
	data[0x1fe], data[0x1ff] = 0x55, 0xaa
	copy(data[0x202:], "HdrS")
	return append(data, content...)
}

// systemNode returns a set-up node booted from a first boot file, its API,
// and a channel that gets a value each time the node is told to restart.
func systemNode(t *testing.T) (*Server, http.Handler, chan struct{}) {
	t.Helper()
	original := restartDelay
	restartDelay = 0
	t.Cleanup(func() { restartDelay = original })
	root := brokenStore(t, goodRelease+"\n\n")
	boot := filepath.Join(root, filepath.Dir(bootFile))
	err := os.MkdirAll(filepath.Join(root, grubDir), 0755)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(root, bootFile), initramfs("first"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(root, kernelFile), bzImage("first"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	// An upload a restart interrupted.
	err = os.WriteFile(filepath.Join(boot, upgradePrefix+"1"), []byte("half"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	restarts := make(chan struct{}, 4)
	s := &Server{Root: root, App: "demo", Keys: []ed25519.PublicKey{testKey.Public().(ed25519.PublicKey)}, Activate: succeed,
		GoHost: "running", KernelRelease: "7.3.7", Restart: func() { restarts <- struct{}{} }}
	s.Initramfs, err = BootedSystem(root, "")
	if err != nil {
		t.Fatal(err)
	}
	s.Kernel, err = BootedKernel(root, "")
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler(), restarts
}

// systemUpload returns an upload of file to GoHost's route, with a statement
// signed by key. A zero field of statement is filled in to match the file and
// the host.
func systemUpload(t *testing.T, s *Server, key ed25519.PrivateKey, file []byte, statement intent.System) *http.Request {
	t.Helper()
	return componentUpload(t, s, intent.ComponentGoHost, key, file, statement)
}

// componentUpload returns an upload of file to the route for component, with
// a statement signed by key that names component unless it names another.
func componentUpload(t *testing.T, s *Server, component string, key ed25519.PrivateKey, file []byte, statement intent.System) *http.Request {
	t.Helper()
	sum := sha256.Sum256(file)
	if statement.Component == "" {
		statement.Component = component
	}
	if statement.SHA256 == "" {
		statement.SHA256 = hex.EncodeToString(sum[:])
	}
	if statement.Size == 0 {
		statement.Size = int64(len(file))
	}
	if statement.Nonce == "" {
		statement.Nonce = statusNonce(t, s)
	}
	signed, err := intent.SignSystem(key, statement)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, field := range []struct {
		name string
		data []byte
	}{{"file", file}, {"statement", encoded}} {
		part, err := writer.CreateFormFile(field.name, field.name)
		if err != nil {
			t.Fatal(err)
		}
		part.Write(field.data)
	}
	writer.Close()
	r := httptest.NewRequest(http.MethodPut, "/v1/system/"+component, &body)
	r.Header.Set("Content-Type", writer.FormDataContentType())
	return r
}

func TestUpgradeReplacesBootFile(t *testing.T) {
	s, handler, restarts := systemNode(t)
	first := s.Initramfs
	leftovers, err := filepath.Glob(filepath.Join(s.Root, filepath.Dir(bootFile), upgradePrefix+"*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("abandoned system files remain: %v, %v", leftovers, err)
	}
	var status struct {
		GoHost    string `json:"gohost"`
		Initramfs string `json:"initramfs"`
	}
	w := call(t, handler, http.MethodGet, "/v1/status", "")
	err = json.Unmarshal(w.Body.Bytes(), &status)
	if err != nil || status.GoHost != "running" || status.Initramfs != first {
		t.Fatalf("status names the system as %+v: %v", status, err)
	}

	// Each of these leaves the boot file alone and the node running.
	other := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize)))
	next := initramfs("second")
	for name, test := range map[string]struct {
		request *http.Request
		want    int
	}{
		"another key":       {systemUpload(t, s, other, next, intent.System{}), 403},
		"another file":      {systemUpload(t, s, testKey, next, intent.System{SHA256: strings.Repeat("a", 64)}), 400},
		"another size":      {systemUpload(t, s, testKey, next, intent.System{Size: 1}), 400},
		"another component": {systemUpload(t, s, testKey, next, intent.System{Component: "kernel"}), 400},
		"an old value":      {systemUpload(t, s, testKey, next, intent.System{Nonce: "used before"}), 403},
		"not an initramfs":  {systemUpload(t, s, testKey, []byte("an app"), intent.System{}), 400},
		"a kernel":          {systemUpload(t, s, testKey, bzImage("second"), intent.System{}), 400},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, test.request)
		if w.Code != test.want {
			t.Errorf("%s: %d %s, want %d", name, w.Code, w.Body, test.want)
		}
	}
	w = call(t, handler, http.MethodPut, "/v1/system/grub", "")
	if w.Code != 404 {
		t.Errorf("an unknown component: %d %s", w.Code, w.Body)
	}
	// A release's manifest and signature are no statement.
	manifest, _ := manifestFor("demo", "", next)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, uploadRequest(t, "/v1/system/gohost", next, manifest))
	if w.Code != 400 {
		t.Errorf("a release sent as a system file: %d %s", w.Code, w.Body)
	}
	unchanged, err := BootedSystem(s.Root, "")
	if err != nil || unchanged != first || len(restarts) != 0 {
		t.Fatalf("a refused upload changed the boot file or restarted the node: %s, %v, %d restarts", unchanged, err, len(restarts))
	}

	request := systemUpload(t, s, testKey, next, intent.System{})
	sent := new(bytes.Buffer)
	sent.ReadFrom(request.Body)
	send := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPut, "/v1/system/gohost", bytes.NewReader(sent.Bytes()))
		r.Header = request.Header
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	w = send()
	if w.Code != http.StatusAccepted {
		t.Fatalf("upgrade: %d %s", w.Code, w.Body)
	}
	select {
	case <-restarts:
	case <-time.After(time.Second):
		t.Fatal("the node was not told to restart")
	}
	// The new file waits beside the current one for GRUB to try it once.
	expectTry(t, s.Root, intent.ComponentGoHost, next, initramfs("first"))
	leftovers, err = filepath.Glob(filepath.Join(s.Root, filepath.Dir(bootFile), ".*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("temporary files remain beside the boot file: %v, %v", leftovers, err)
	}
	// What the node runs does not change until it restarts.
	w = call(t, handler, http.MethodGet, "/v1/status", "")
	err = json.Unmarshal(w.Body.Bytes(), &status)
	if err != nil || status.Initramfs != first {
		t.Fatalf("status before the restart names %+v: %v", status, err)
	}

	// Nothing else starts once the node is restarting.
	w = send()
	if w.Code != 409 || !strings.Contains(w.Body.String(), "restarting") {
		t.Errorf("a second upgrade: %d %s", w.Code, w.Body)
	}
	w = call(t, handler, http.MethodPost, "/v1/releases/"+newRelease+"/activate", signedIntent(t, s, newRelease))
	if w.Code != 409 || !strings.Contains(w.Body.String(), "restarting") {
		t.Errorf("an activation during the restart: %d %s", w.Code, w.Body)
	}
	if len(restarts) != 0 {
		t.Error("the node was told to restart twice")
	}
}

// A used statement does not work again, here on a node that did restart.
func TestUpgradeStatementWorksOnce(t *testing.T) {
	s, handler, restarts := systemNode(t)
	next := initramfs("second")
	request := systemUpload(t, s, testKey, next, intent.System{})
	sent := new(bytes.Buffer)
	sent.ReadFrom(request.Body)
	send := func() int {
		r := httptest.NewRequest(http.MethodPut, "/v1/system/gohost", bytes.NewReader(sent.Bytes()))
		r.Header = request.Header
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if code := send(); code != http.StatusAccepted {
		t.Fatalf("upgrade: %d", code)
	}
	<-restarts
	// The restarted node has no memory of the first one.
	s.mu.Lock()
	s.restarting = false
	s.mu.Unlock()
	statusNonce(t, s)
	if code := send(); code != 403 {
		t.Fatalf("a replayed upgrade: %d", code)
	}
}

// Without a way to restart, a store has no system route.
func TestNoUpgradeWithoutRestart(t *testing.T) {
	s := &Server{Root: brokenStore(t, goodRelease+"\n\n"), App: "demo", Activate: succeed}
	w := call(t, s.Handler(), http.MethodPut, "/v1/system/gohost", "")
	if w.Code != 404 && w.Code != 405 {
		t.Fatalf("system route without a restart: %d", w.Code)
	}
}

func TestUpgradeReplacesKernel(t *testing.T) {
	s, handler, restarts := systemNode(t)
	firstKernel, firstInitramfs := s.Kernel, s.Initramfs
	var status struct {
		Initramfs     string `json:"initramfs"`
		Kernel        string `json:"kernel"`
		KernelRelease string `json:"kernel_release"`
	}
	w := call(t, handler, http.MethodGet, "/v1/status", "")
	err := json.Unmarshal(w.Body.Bytes(), &status)
	if err != nil || status.Kernel != firstKernel || status.Initramfs != firstInitramfs || status.Kernel == status.Initramfs || status.KernelRelease != "7.3.7" {
		t.Fatalf("status names the system as %+v: %v", status, err)
	}

	// Each of these leaves both boot files alone and the node running.
	next := bzImage("second")
	for name, test := range map[string]struct {
		request *http.Request
		want    int
	}{
		"a statement for gohost": {componentUpload(t, s, intent.ComponentKernel, testKey, next, intent.System{Component: intent.ComponentGoHost}), 400},
		"another file":           {componentUpload(t, s, intent.ComponentKernel, testKey, next, intent.System{SHA256: strings.Repeat("a", 64)}), 400},
		"another size":           {componentUpload(t, s, intent.ComponentKernel, testKey, next, intent.System{Size: 1}), 400},
		"an initramfs":           {componentUpload(t, s, intent.ComponentKernel, testKey, initramfs("second"), intent.System{}), 400},
		"a short file":           {componentUpload(t, s, intent.ComponentKernel, testKey, []byte("HdrS"), intent.System{}), 400},
		"an old value":           {componentUpload(t, s, intent.ComponentKernel, testKey, next, intent.System{Nonce: "used before"}), 403},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, test.request)
		if w.Code != test.want {
			t.Errorf("%s: %d %s, want %d", name, w.Code, w.Body, test.want)
		}
	}
	kernel, err := BootedKernel(s.Root, "")
	if err != nil || kernel != firstKernel || len(restarts) != 0 {
		t.Fatalf("a refused upload changed the kernel or restarted the node: %s, %v, %d restarts", kernel, err, len(restarts))
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, componentUpload(t, s, intent.ComponentKernel, testKey, next, intent.System{}))
	if w.Code != http.StatusAccepted {
		t.Fatalf("upgrade: %d %s", w.Code, w.Body)
	}
	select {
	case <-restarts:
	case <-time.After(time.Second):
		t.Fatal("the node was not told to restart")
	}
	expectTry(t, s.Root, intent.ComponentKernel, next, bzImage("first"))
	unchanged, err := BootedSystem(s.Root, "")
	if err != nil || unchanged != firstInitramfs {
		t.Fatalf("a kernel upgrade changed the initramfs: %s, %v", unchanged, err)
	}
	leftovers, err := filepath.Glob(filepath.Join(s.Root, filepath.Dir(kernelFile), ".*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("temporary files remain beside the kernel: %v, %v", leftovers, err)
	}
	// What the node runs does not change until it restarts.
	w = call(t, handler, http.MethodGet, "/v1/status", "")
	err = json.Unmarshal(w.Body.Bytes(), &status)
	if err != nil || status.Kernel != firstKernel {
		t.Fatalf("status before the restart names %+v: %v", status, err)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, systemUpload(t, s, testKey, initramfs("third"), intent.System{Nonce: "any"}))
	if w.Code != 409 || !strings.Contains(w.Body.String(), "restarting") {
		t.Errorf("a GoHost upgrade during the restart: %d %s", w.Code, w.Body)
	}
}

// expectTry checks that the disk at root holds next as the file GRUB tries
// once for component, that current is still the current file, and that
// GRUB's environment block asks for the try.
func expectTry(t *testing.T, root, component string, next, current []byte) {
	t.Helper()
	part := bootComponents[component]
	tried, err := os.ReadFile(filepath.Join(root, part.try))
	if err != nil || !bytes.Equal(tried, next) {
		t.Fatalf("the new %s was not stored to try: %v", component, err)
	}
	kept, err := os.ReadFile(filepath.Join(root, part.path))
	if err != nil || !bytes.Equal(kept, current) {
		t.Fatalf("the current %s changed before the new one booted: %v", component, err)
	}
	env, err := os.ReadFile(filepath.Join(root, grubEnvFile))
	if err != nil || len(env) != 1024 || !bytes.HasPrefix(env, []byte("# GRUB Environment Block\ntry="+component+"\n#")) {
		t.Fatalf("GRUB's environment block is %q: %v", env, err)
	}
}

// A node that comes up on a new file keeps it, and reports it at that boot.
func TestConfirmTry(t *testing.T) {
	for _, test := range []struct {
		component     string
		current, next []byte
	}{
		{intent.ComponentGoHost, initramfs("first"), initramfs("second")},
		{intent.ComponentKernel, bzImage("first"), bzImage("second")},
	} {
		s, handler, restarts := systemNode(t)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, componentUpload(t, s, test.component, testKey, test.next, intent.System{}))
		if w.Code != http.StatusAccepted {
			t.Fatalf("%s: upgrade: %d %s", test.component, w.Code, w.Body)
		}
		<-restarts

		// GRUB boots the new file, and GoHost hashes the one it booted.
		sum := sha256.Sum256(test.next)
		booted, err := BootedSystem(s.Root, test.component)
		if test.component == intent.ComponentKernel {
			booted, err = BootedKernel(s.Root, test.component)
		}
		if err != nil || booted != hex.EncodeToString(sum[:]) {
			t.Fatalf("%s: a try boot hashes %s: %v", test.component, booted, err)
		}
		err = s.ConfirmTry(test.component)
		if err != nil {
			t.Fatal(err)
		}
		part := bootComponents[test.component]
		current, err := os.ReadFile(filepath.Join(s.Root, part.path))
		if err != nil || !bytes.Equal(current, test.next) {
			t.Fatalf("%s: the new file is not the current one: %v", test.component, err)
		}
		_, err = os.Stat(filepath.Join(s.Root, part.try))
		if !os.IsNotExist(err) {
			t.Fatalf("%s: the tried file remains: %v", test.component, err)
		}
	}
}

func TestGrubEnv(t *testing.T) {
	for _, component := range []string{"", intent.ComponentGoHost, intent.ComponentKernel} {
		env := grubEnv(component)
		if len(env) != 1024 {
			t.Errorf("%q: %d bytes", component, len(env))
		}
		values := strings.TrimRight(string(env), "#")
		want := "# GRUB Environment Block\n"
		if component != "" {
			want += "try=" + component + "\n"
		}
		if values != want {
			t.Errorf("%q: block starts %q", component, values)
		}
	}
}

// A node made before GoHost carried GRUB's files gets them once.
func TestInstallBootLoader(t *testing.T) {
	s, _, _ := systemNode(t)
	source := t.TempDir()
	err := os.MkdirAll(filepath.Join(source, "i386-pc"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"grub.cfg": "insmod loadenv\n", "i386-pc/loadenv.mod": "loadenv", "i386-pc/test.mod": "test"}
	for name, data := range files {
		err = os.WriteFile(filepath.Join(source, name), []byte(data), 0644)
		if err != nil {
			t.Fatal(err)
		}
	}
	// The node has the old grub.cfg and no environment block.
	err = os.WriteFile(filepath.Join(s.Root, grubDir, "grub.cfg"), []byte("old\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	err = s.InstallBootLoader(source)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		got, err := os.ReadFile(filepath.Join(s.Root, grubDir, name))
		if err != nil || string(got) != data {
			t.Errorf("%s is %q: %v", name, got, err)
		}
	}
	env, err := os.ReadFile(filepath.Join(s.Root, grubEnvFile))
	if err != nil || !bytes.Equal(env, grubEnv("")) {
		t.Errorf("GRUB's environment block is %q: %v", env, err)
	}
	// A pending try is kept, as the block is only written when it is not one.
	err = os.WriteFile(filepath.Join(s.Root, grubEnvFile), grubEnv(intent.ComponentGoHost), 0644)
	if err != nil {
		t.Fatal(err)
	}
	err = s.InstallBootLoader(source)
	if err != nil {
		t.Fatal(err)
	}
	env, err = os.ReadFile(filepath.Join(s.Root, grubEnvFile))
	if err != nil || !bytes.Equal(env, grubEnv(intent.ComponentGoHost)) {
		t.Errorf("installing again changed the environment block to %q: %v", env, err)
	}
	// Without modules, nothing is installed.
	err = s.InstallBootLoader(t.TempDir())
	if err == nil {
		t.Error("installed from a folder with no GRUB modules")
	}
}
