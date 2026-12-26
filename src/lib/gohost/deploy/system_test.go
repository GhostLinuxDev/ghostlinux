package deploy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/bootfiles"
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
	original := RestartDelay
	RestartDelay = 0
	t.Cleanup(func() { RestartDelay = original })
	root := brokenStore(t, goodRelease+"\n\n")
	boot := filepath.Join(root, filepath.Dir(bootfiles.BootFile))
	err := os.MkdirAll(filepath.Join(root, bootfiles.GrubDir), 0755)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(root, bootfiles.BootFile), initramfs("first"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(root, bootfiles.KernelFile), bzImage("first"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	// An upload a restart interrupted.
	err = os.WriteFile(filepath.Join(boot, bootfiles.UpgradePrefix+"1"), []byte("half"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	restarts := make(chan struct{}, 4)
	s := &Server{Root: root, App: "demo", Keys: []ed25519.PublicKey{testKey.Public().(ed25519.PublicKey)}, Activate: succeed,
		GoHost: "running", KernelRelease: "7.3.7", Restart: func() { restarts <- struct{}{} }}
	files := bootfiles.Store{Root: root}
	if err := files.Cleanup(); err != nil {
		t.Fatal(err)
	}
	s.Install = func(k, i, m []byte, p intent.Signed) error { return files.Stage(k, i) }
	s.Kernel, s.Initramfs, err = bootfiles.Booted(root, false)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler(), restarts
}

func TestGrubEnv(t *testing.T) {
	for try, want := range map[bool]string{false: "", true: "try=release\n"} {
		env := bootfiles.GrubEnv(try)
		if len(env) != 1024 {
			t.Errorf("%v: %d bytes", try, len(env))
		}
		values := strings.TrimRight(string(env), "#")
		if values != "# GRUB Environment Block\n"+want {
			t.Errorf("%v: block starts %q", try, values)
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
	err = os.WriteFile(filepath.Join(s.Root, bootfiles.GrubDir, "grub.cfg"), []byte("old\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	err = (bootfiles.Store{Root: s.Root}).InstallBootLoader(source)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		got, err := os.ReadFile(filepath.Join(s.Root, bootfiles.GrubDir, name))
		if err != nil || string(got) != data {
			t.Errorf("%s is %q: %v", name, got, err)
		}
	}
	env, err := os.ReadFile(filepath.Join(s.Root, bootfiles.GrubEnvFile))
	if err != nil || !bytes.Equal(env, bootfiles.GrubEnv(false)) {
		t.Errorf("GRUB's environment block is %q: %v", env, err)
	}
	// A pending try is kept, as the block is only written when it is not one.
	err = os.WriteFile(filepath.Join(s.Root, bootfiles.GrubEnvFile), bootfiles.GrubEnv(true), 0644)
	if err != nil {
		t.Fatal(err)
	}
	err = (bootfiles.Store{Root: s.Root}).InstallBootLoader(source)
	if err != nil {
		t.Fatal(err)
	}
	env, err = os.ReadFile(filepath.Join(s.Root, bootfiles.GrubEnvFile))
	if err != nil || !bytes.Equal(env, bootfiles.GrubEnv(true)) {
		t.Errorf("installing again changed the environment block to %q: %v", env, err)
	}
	// Without modules, nothing is installed.
	err = (bootfiles.Store{Root: s.Root}).InstallBootLoader(t.TempDir())
	if err == nil {
		t.Error("installed from a folder with no GRUB modules")
	}
}

// releaseUpload returns an upload of a release to its route, with a statement
// signed by key for the manifest. A zero field of statement is filled in to
// match the manifest and the host.
func releaseUpload(t *testing.T, s *Server, key ed25519.PrivateKey, manifest, kernel, initramfs []byte, statement intent.System) *http.Request {
	t.Helper()
	sum := sha256.Sum256(manifest)
	if statement.Component == "" {
		statement.Component = intent.ComponentRelease
	}
	if statement.SHA256 == "" {
		statement.SHA256 = hex.EncodeToString(sum[:])
	}
	if statement.Size == 0 {
		statement.Size = int64(len(manifest))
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
	}{{"manifest", manifest}, {"kernel", kernel}, {"initramfs", initramfs}, {"statement", encoded}} {
		part, err := writer.CreateFormFile(field.name, field.name)
		if err != nil {
			t.Fatal(err)
		}
		part.Write(field.data)
	}
	writer.Close()
	r := httptest.NewRequest(http.MethodPut, "/v1/system/release", &body)
	r.Header.Set("Content-Type", writer.FormDataContentType())
	return r
}

// A release's kernel and initramfs are tried together, once Release has
// checked them, and kept together.
func TestUpgradeRelease(t *testing.T) {
	s, _, restarts := systemNode(t)
	manifest, kernel, next := []byte(`{"manifest":1}`), bzImage("release"), initramfs("release")
	var checked [][]byte
	s.Release = func(m, k, i []byte) (string, error) {
		if bytes.Contains(m, []byte("old")) {
			return "", errors.New("the node runs release 2026.12.2, which is not older than 2026.12.1")
		}
		checked = [][]byte{m, k, i}
		return "2026.12.2", nil
	}
	handler := s.Handler()

	// Each of these leaves the boot files alone and the node running.
	other := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize)))
	for name, test := range map[string]struct {
		request *http.Request
		want    int
	}{
		"another key":            {releaseUpload(t, s, other, manifest, kernel, next, intent.System{}), 403},
		"a statement for gohost": {releaseUpload(t, s, testKey, manifest, kernel, next, intent.System{Component: "gohost"}), 400},
		"another manifest":       {releaseUpload(t, s, testKey, manifest, kernel, next, intent.System{SHA256: strings.Repeat("a", 64)}), 400},
		"another size":           {releaseUpload(t, s, testKey, manifest, kernel, next, intent.System{Size: 1}), 400},
		"swapped files":          {releaseUpload(t, s, testKey, manifest, next, kernel, intent.System{}), 400},
		"no kernel":              {releaseUpload(t, s, testKey, manifest, nil, next, intent.System{}), 400},
		"a short kernel":         {releaseUpload(t, s, testKey, manifest, []byte("HdrS"), next, intent.System{}), 400},
		"an old value":           {releaseUpload(t, s, testKey, manifest, kernel, next, intent.System{Nonce: "used before"}), 403},
		"an older release":       {releaseUpload(t, s, testKey, []byte(`{"old":1}`), kernel, next, intent.System{}), 400},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, test.request)
		if w.Code != test.want {
			t.Errorf("%s: %d %s, want %d", name, w.Code, w.Body, test.want)
		}
	}
	// The kernel and GoHost go only together.
	for _, component := range []string{"gohost", "kernel"} {
		w := call(t, handler, http.MethodPut, "/v1/system/"+component, "")
		if w.Code != 404 && w.Code != 405 {
			t.Errorf("a %s route: %d %s", component, w.Code, w.Body)
		}
	}
	if len(restarts) != 0 || checked != nil {
		t.Fatal("a refused release restarted the node or was taken")
	}

	request := releaseUpload(t, s, testKey, manifest, kernel, next, intent.System{})
	sent := new(bytes.Buffer)
	sent.ReadFrom(request.Body)
	send := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPut, "/v1/system/release", bytes.NewReader(sent.Bytes()))
		r.Header = request.Header
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	w := send()
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), "2026.12.2") {
		t.Fatalf("upgrade: %d %s", w.Code, w.Body)
	}
	<-restarts
	// Nothing else starts once the node is restarting.
	w = send()
	if w.Code != 409 || !strings.Contains(w.Body.String(), "restarting") {
		t.Errorf("a second upgrade: %d %s", w.Code, w.Body)
	}
	w = call(t, handler, http.MethodPost, "/v1/releases/"+newRelease+"/activate", signedIntent(t, s, newRelease))
	if w.Code != 409 || !strings.Contains(w.Body.String(), "restarting") {
		t.Errorf("an activation during the restart: %d %s", w.Code, w.Body)
	}
	// A used statement does not work again, here once the node is up.
	s.mu.Lock()
	s.restarting = false
	s.mu.Unlock()
	statusNonce(t, s)
	w = send()
	if w.Code != 403 {
		t.Errorf("a replayed upgrade: %d %s", w.Code, w.Body)
	}
	if len(restarts) != 0 {
		t.Error("the node was told to restart twice")
	}
	if !bytes.Equal(checked[1], kernel) || !bytes.Equal(checked[2], next) {
		t.Fatal("Release did not check the files sent")
	}
	tried, err := os.ReadFile(filepath.Join(s.Root, bootfiles.KernelTry))
	if err != nil || !bytes.Equal(tried, kernel) {
		t.Fatalf("the kernel was not stored to try: %v", err)
	}
	env, err := os.ReadFile(filepath.Join(s.Root, bootfiles.GrubEnvFile))
	if err != nil || !bytes.HasPrefix(env, []byte("# GRUB Environment Block\ntry=release\n#")) {
		t.Fatalf("GRUB's environment block is %q: %v", env, err)
	}
	current, err := os.ReadFile(filepath.Join(s.Root, bootfiles.BootFile))
	if err != nil || !bytes.Equal(current, initramfs("first")) {
		t.Fatal("the current initramfs changed before the release booted")
	}
}

// TryRelease stores both files and restarts, as the update client asks, and
// a try boot of a release hashes and keeps both new files.
func TestTryRelease(t *testing.T) {
	s, _, restarts := systemNode(t)
	err := s.TryRelease(initramfs("x"), bzImage("x"))
	if err == nil {
		t.Fatal("tried swapped files")
	}
	kernel, next := bzImage("release"), initramfs("release")
	err = s.TryRelease(kernel, next)
	if err != nil {
		t.Fatal(err)
	}
	<-restarts
	err = s.TryRelease(kernel, next)
	if err == nil {
		t.Fatal("tried a release while restarting")
	}
	bootedKernel, booted, err := bootfiles.Booted(s.Root, true)
	if err != nil || bootedKernel != hex.EncodeToString(sha(kernel)) || booted != hex.EncodeToString(sha(next)) {
		t.Fatalf("a release's try boot hashes kernel %s and initramfs %s: %v", bootedKernel, booted, err)
	}
	err = (bootfiles.Store{Root: s.Root}).ConfirmTry()
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]byte{bootfiles.KernelFile: kernel, bootfiles.BootFile: next} {
		current, err := os.ReadFile(filepath.Join(s.Root, path))
		if err != nil || !bytes.Equal(current, want) {
			t.Fatalf("%s is not the release's: %v", path, err)
		}
	}
	for _, path := range []string{bootfiles.KernelTry, bootfiles.BootTry} {
		_, err = os.Stat(filepath.Join(s.Root, path))
		if !os.IsNotExist(err) {
			t.Fatalf("the tried %s remains: %v", path, err)
		}
	}
	// A boot of the current files hashes them, the release's now.
	bootedKernel, booted, err = bootfiles.Booted(s.Root, false)
	if err != nil || bootedKernel != hex.EncodeToString(sha(kernel)) || booted != hex.EncodeToString(sha(next)) {
		t.Fatalf("after the release was kept, a boot hashes kernel %s and initramfs %s: %v", bootedKernel, booted, err)
	}
}

// A node whose GoHost has no update client has no release route.
func TestNoReleaseRoute(t *testing.T) {
	s, handler, _ := systemNode(t)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, releaseUpload(t, s, testKey, []byte("{}"), bzImage("r"), initramfs("r"), intent.System{}))
	if w.Code != 404 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func sha(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}
