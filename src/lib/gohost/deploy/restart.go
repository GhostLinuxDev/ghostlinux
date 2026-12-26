package deploy

import (
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"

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

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// stopFile holds how long the node took to stop before its last restart, on
// the boot disk, for the next boot to report.
const stopFile = "boot/last-stop"

// BootTimes says how long the node took to come up, stage by stage, in
// milliseconds. Each stage starts where the one before it ended.
type BootTimes struct {
	// Stopping is from the restart request to the boot disk being left
	// clean, on the node's run before this one. It is zero when that run did
	// not end in a restart GoHost made.
	Stopping int64 `json:"stopping_ms,omitempty"`
	// Kernel is from the kernel starting to GoHost starting. The kernel
	// takes its address by DHCP in this time.
	Kernel int64 `json:"kernel_ms"`
	// Disk is until the boot disk is mounted.
	Disk int64 `json:"disk_ms"`
	// App is until the node has its settings and has started its release.
	App int64 `json:"app_ms"`
	// API is until the deploy API is about to listen.
	API int64 `json:"api_ms"`
}

// restart restarts the node when a statement signed for this host's
// one-time value asks it to. It answers before the node stops.
func (s *Server) restart(w http.ResponseWriter, r *http.Request) {
	var request intent.Signed
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	err := json.NewDecoder(r.Body).Decode(&request)
	if err != nil && !errors.Is(err, io.EOF) {
		fail(w, 400, "statement", "expected a signed restart statement")
		return
	}
	statement, err := s.verifyRestart(request)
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

// verifyRestart returns the statement if one of the host's keys signed it.
func (s *Server) verifyRestart(request intent.Signed) (intent.Restart, error) {
	err := errors.New("this host has no deploy public key")
	for _, key := range s.signers(keys.ScopeDeploy, "") {
		var statement intent.Restart
		statement, err = request.VerifyRestart(key)
		if err == nil {
			return statement, nil
		}
	}
	return intent.Restart{}, err
}

// WriteStopping records on the disk at root how long the node took to stop,
// for the next boot to report. Call it just before the disk is unmounted.
func WriteStopping(root string, stopping time.Duration) error {
	path := filepath.Join(root, stopFile)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(strconv.FormatInt(stopping.Milliseconds(), 10) + "\n")
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return storage.SyncDir(filepath.Dir(path))
}

// ReadStopping returns how long the node took to stop before this boot, in
// milliseconds, and removes the record, so that a boot that follows a power
// cycle reports none. It returns zero when there is no record.
func ReadStopping(root string) int64 {
	path := filepath.Join(root, stopFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0
	}
	if err != nil {
		log.Printf("GoHost init: read how long the last stop took: %v", err)
		return 0
	}
	err = os.Remove(path)
	if err != nil {
		log.Printf("GoHost init: remove the record of the last stop: %v", err)
	}
	stopping, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || stopping < 0 {
		return 0
	}
	return stopping
}
