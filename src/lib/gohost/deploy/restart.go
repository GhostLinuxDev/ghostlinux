package deploy

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// Persist shutdown duration for the next boot report.
const stopFile = "last-stop"

// BootTimes reports consecutive boot stages in milliseconds.
type BootTimes struct {
	// Stopping spans restart request through disk cleanup, or zero after an
	// external restart.
	Stopping int64 `json:"stopping_ms,omitempty"`
	// Kernel includes DHCP before GoHost starts.
	Kernel int64 `json:"kernel_ms"`
	// Disk is until the boot disk is mounted.
	Disk int64 `json:"disk_ms"`
	// App is until the node has its settings and has started its release.
	App int64 `json:"app_ms"`
	// API is until the deploy API is about to listen.
	API int64 `json:"api_ms"`
}

// Verify the signed host nonce and respond before stopping.
func (s *Server) restart(w http.ResponseWriter, r *http.Request) {
	var request intent.Signed
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	err := json.NewDecoder(r.Body).Decode(&request)
	if err != nil && !errors.Is(err, io.EOF) {
		fail(w, 400, "statement", "expected a signed restart statement")
		return
	}
	statement, err := verifyStatement(s.Keyring.Keys(keys.ScopeDeploy, ""), request.VerifyRestart)
	if err != nil {
		fail(w, 403, "statement", err.Error())
		return
	}
	// An upload in progress would be lost.
	if !uploading.TryLock() {
		fail(w, 409, "upload_busy", "an upload is in progress; try again when it has finished")
		return
	}
	defer uploading.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.restarting {
		failRestarting(w)
		return
	}
	if s.result.State == "activating" {
		fail(w, 409, "activation_busy", "wait for the current activation before restarting the node")
		return
	}
	if !s.useNonce(statement.Nonce) {
		fail(w, 403, "statement", "restart statement was not signed for this host's current one-time value; read the status and sign again")
		return
	}
	s.restarting = true
	log.Print("GoHost deploy: restarting, as a signed statement asks")
	writeJSON(w, http.StatusAccepted, map[string]bool{"restarting": true})
	time.AfterFunc(RestartDelay, s.Restart)
}

// WriteStopping records shutdown duration just before unmount.
func WriteStopping(root string, stopping time.Duration) error {
	path := filepath.Join(root, stopFile)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	data := strconv.FormatInt(stopping.Milliseconds(), 10) + "\n"
	if err := storage.WriteAndClose(f, []byte(data)); err != nil {
		return err
	}
	return storage.SyncDir(filepath.Dir(path))
}

// ReadStopping consumes shutdown milliseconds or returns zero if absent.
func ReadStopping(root string) int64 {
	path := filepath.Join(root, stopFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0
	}
	if err != nil {
		log.Printf("GoHost manager: read how long the last stop took: %v", err)
		return 0
	}
	err = os.Remove(path)
	if err != nil {
		log.Printf("GoHost manager: remove the record of the last stop: %v", err)
	}
	stopping, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || stopping < 0 {
		return 0
	}
	return stopping
}
