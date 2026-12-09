package deploy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/intent"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

const (
	// bootFile is the initramfs GRUB loads, on the boot disk beside the
	// releases. It holds GoHost, the CA bundle and the deploy public keys.
	bootFile = "boot/initramfs.cpio.gz"
	// kernelFile is the kernel GRUB loads, beside the initramfs.
	kernelFile = "boot/bzImage"
	// grubDir holds GRUB's grub.cfg, its modules and its environment block.
	grubDir = "boot/grub"
	// grubEnvFile is GRUB's environment block. GoHost sets try in it to boot
	// a new file once, and GRUB clears it before booting that file.
	grubEnvFile = grubDir + "/grubenv"
	// upgradePrefix marks a boot file that is still being written.
	upgradePrefix = ".upgrade-"
	// maxSystemUpload bounds a boot file. A node's initramfs is about 4 MiB
	// and its kernel about 2 MiB.
	maxSystemUpload = 16 << 20
)

// bootComponent is a part of the node's system that the deploy API can
// replace: a file on the boot disk that GRUB loads.
type bootComponent struct {
	// path is the file, relative to the boot disk, and try the new file
	// GRUB boots once in its place.
	path, try string
	// looksRight reports whether data is the right kind of file, so that
	// one component is not put in place of another.
	looksRight func(data []byte) bool
	// kind names the kind of file for a person to read.
	kind string
}

// bootComponents are the parts a signed statement can name.
var bootComponents = map[string]bootComponent{
	// Every initramfs the build makes is compressed with gzip.
	intent.ComponentGoHost: {path: bootFile, try: "boot/initramfs.try.cpio.gz", kind: "a gzip-compressed initramfs", looksRight: func(data []byte) bool {
		return bytes.HasPrefix(data, []byte{0x1f, 0x8b})
	}},
	intent.ComponentKernel: {path: kernelFile, try: "boot/bzImage.try", kind: "a Linux bzImage", looksRight: isBzImage},
}

// isBzImage reports whether data starts with the x86 boot sector and the
// setup header that GRUB's linux command reads.
func isBzImage(data []byte) bool {
	return len(data) > 0x206 && data[0x1fe] == 0x55 && data[0x1ff] == 0xaa && string(data[0x202:0x206]) == "HdrS"
}

// restartDelay is how long the node waits to restart after accepting a boot
// file, so that the answer reaches ghost first.
var restartDelay = 250 * time.Millisecond

// BootedSystem returns the SHA-256 of the initramfs on the disk at root that
// the node started from: the new one when try, from the kernel command line,
// is ComponentGoHost. Read it at boot, before the deploy API can replace the
// file.
func BootedSystem(root, try string) (string, error) {
	return fileHash(filepath.Join(root, bootPath(intent.ComponentGoHost, try)))
}

// BootedKernel returns the SHA-256 of the kernel on the disk at root that the
// node started from, as BootedSystem does for the initramfs.
func BootedKernel(root, try string) (string, error) {
	return fileHash(filepath.Join(root, bootPath(intent.ComponentKernel, try)))
}

// bootPath returns the file GRUB loaded for component when try names the
// component it tried, or a release, which tries both.
func bootPath(component, try string) string {
	if try == component || try == intent.ComponentRelease {
		return bootComponents[component].try
	}
	return bootComponents[component].path
}

// grubEnv returns GRUB's environment block with try set to component, or
// with nothing set when component is empty. The block is always 1024 bytes.
func grubEnv(component string) []byte {
	block := []byte("# GRUB Environment Block\n")
	if component != "" {
		block = append(block, "try="+component+"\n"...)
	}
	return append(block, bytes.Repeat([]byte("#"), 1024-len(block))...)
}

// ConfirmTry makes the new file the node booted for component its current
// one, once the node is up on it. Call it at boot when the kernel command
// line names component as tried. Until then, the next boot runs the current
// files.
func (s *Server) ConfirmTry(component string) error {
	names := []string{component}
	if component == intent.ComponentRelease {
		names = []string{intent.ComponentKernel, intent.ComponentGoHost}
	}
	uploading.Lock()
	defer uploading.Unlock()
	for _, name := range names {
		part, ok := bootComponents[name]
		if !ok {
			return fmt.Errorf("no system component %q", component)
		}
		err := os.Rename(filepath.Join(s.Root, part.try), filepath.Join(s.Root, part.path))
		if err != nil {
			return err
		}
	}
	return syncDir(filepath.Join(s.Root, filepath.Dir(bootFile)))
}

// InstallBootLoader puts the GRUB modules and grub.cfg at source on the boot
// disk, where they differ, and an empty environment block where there is
// none, so that a node made before them can try a new file and fall back.
// grub.cfg goes last, as it loads the modules.
func (s *Server) InstallBootLoader(source string) error {
	uploading.Lock()
	defer uploading.Unlock()
	modules, err := filepath.Glob(filepath.Join(source, "i386-pc", "*.mod"))
	if err != nil {
		return err
	}
	if len(modules) == 0 {
		return fmt.Errorf("no GRUB modules in %s", source)
	}
	err = os.MkdirAll(filepath.Join(s.Root, grubDir, "i386-pc"), 0755)
	if err != nil {
		return err
	}
	env, err := os.Stat(filepath.Join(s.Root, grubEnvFile))
	if err != nil || env.Size() != 1024 {
		err = s.replaceBootFile(grubEnvFile, grubEnv(""))
		if err != nil {
			return err
		}
		log.Print("GoHost deploy: wrote GRUB's environment block")
	}
	var names []string
	for _, module := range modules {
		names = append(names, filepath.Join("i386-pc", filepath.Base(module)))
	}
	for _, name := range append(names, "grub.cfg") {
		data, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			return err
		}
		disk := filepath.Join(grubDir, name)
		current, err := os.ReadFile(filepath.Join(s.Root, disk))
		if err == nil && bytes.Equal(current, data) {
			continue
		}
		err = s.replaceBootFile(disk, data)
		if err != nil {
			return err
		}
		log.Printf("GoHost deploy: installed %s", disk)
	}
	return nil
}

func fileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hash := sha256.New()
	_, err = io.Copy(hash, f)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// upgrade stores a new boot file for GoHost's initramfs or the kernel, and
// restarts the node to try it once. A statement signed for this host's
// one-time value names the component and the file, so the upload cannot be
// replayed, sent to another host, put in place of another component or
// passed off as an app's release. The node keeps its current file until it
// is up on the new one; if the new one does not boot, the next boot runs the
// current one.
func (s *Server) upgrade(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("component")
	component, ok := bootComponents[name]
	if !ok {
		fail(w, 404, "component", "this node can replace gohost or kernel and nothing else")
		return
	}
	if !uploading.TryLock() {
		fail(w, 409, "upload_busy", "another upload is in progress; try again when it has finished")
		return
	}
	defer uploading.Unlock()
	extendUploadDeadlines(w, uploadTimeout)
	r.Body = http.MaxBytesReader(w, r.Body, maxSystemUpload+maxUploadFields)
	files, ok := readFields(w, r, map[string]int64{"file": maxSystemUpload, "statement": 4096}, uploadTimeout)
	if !ok {
		return
	}
	file := files["file"]
	var request intent.Signed
	err := json.Unmarshal(files["statement"], &request)
	if err != nil || len(file) == 0 {
		fail(w, 400, "multipart", "expected a system file and its signed statement")
		return
	}
	statement, err := s.verifySystem(request)
	if err != nil {
		fail(w, 403, "statement", err.Error())
		return
	}
	sum := sha256.Sum256(file)
	if statement.Component != name || statement.SHA256 != hex.EncodeToString(sum[:]) || statement.Size != int64(len(file)) {
		fail(w, 400, "statement", "system update statement does not match the file or the component")
		return
	}
	if !component.looksRight(file) {
		fail(w, 400, "file", "expected "+component.kind+" for "+name)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.restarting {
		failRestarting(w)
		return
	}
	if s.result.State == "activating" {
		fail(w, 409, "activation_busy", "wait for the current activation before replacing the node's system")
		return
	}
	if !s.useNonce(statement.Nonce) {
		fail(w, 403, "statement", "system update statement was not signed for this host's current one-time value; read the status and sign again")
		return
	}
	// GRUB boots the new file once. If it does not come up, the next boot
	// runs the current one.
	err = s.tryFiles(name, map[string][]byte{component.try: file})
	if errors.Is(err, syscall.ENOSPC) {
		fail(w, 507, "storage", "the boot disk has no room for the system file")
		return
	}
	if err != nil {
		log.Printf("GoHost deploy: store system file %s: %v", statement.SHA256, err)
		fail(w, 500, "storage", "could not store the system file")
		return
	}
	log.Printf("GoHost deploy: stored %s boot file %s; restarting to run it", name, statement.SHA256)
	writeJSON(w, http.StatusAccepted, map[string]string{"component": name, "sha256": statement.SHA256})
	time.AfterFunc(restartDelay, s.Restart)
}

// tryFiles writes files, by their paths on the boot disk, and sets GRUB to
// boot them once as try, and marks the node as restarting. Call it with
// uploading and s.mu held.
func (s *Server) tryFiles(try string, files map[string][]byte) error {
	for path, data := range files {
		err := s.replaceBootFile(path, data)
		if err != nil {
			return err
		}
	}
	err := s.replaceBootFile(grubEnvFile, grubEnv(try))
	if err != nil {
		return err
	}
	s.restarting = true
	return nil
}

// releaseFiles are where a release's kernel and initramfs go to be tried.
func releaseFiles(kernel, initramfs []byte) map[string][]byte {
	return map[string][]byte{
		bootComponents[intent.ComponentKernel].try: kernel,
		bootComponents[intent.ComponentGoHost].try: initramfs,
	}
}

// TryRelease puts a release's kernel and initramfs in place for GRUB to boot
// once together, and restarts the node, as the update client asks in the
// node's window. It refuses while an upload or an activation is under way.
func (s *Server) TryRelease(kernel, initramfs []byte) error {
	if !isBzImage(kernel) || !bootComponents[intent.ComponentGoHost].looksRight(initramfs) {
		return errors.New("the release's kernel or initramfs is not the right kind of file")
	}
	if !uploading.TryLock() {
		return errors.New("an upload is in progress")
	}
	defer uploading.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.restarting {
		return errors.New("the node is restarting")
	}
	if s.result.State == "activating" {
		return errors.New("an activation is in progress")
	}
	err := s.tryFiles(intent.ComponentRelease, releaseFiles(kernel, initramfs))
	if err != nil {
		return err
	}
	log.Print("GoHost deploy: stored a release's kernel and initramfs; restarting to run them")
	time.AfterFunc(restartDelay, s.Restart)
	return nil
}

// maxManifestUpload bounds a release's manifest.
const maxManifestUpload = 256 << 10

// upgradeRelease installs a project release that ghost upgrade sends: its
// signed manifest, its kernel and its initramfs, which the node boots once
// together. A statement signed for this host's one-time value names the
// manifest, and Release checks the manifest's own signature, that the
// release is newer than the node runs, and the files against it.
func (s *Server) upgradeRelease(w http.ResponseWriter, r *http.Request) {
	if !uploading.TryLock() {
		fail(w, 409, "upload_busy", "another upload is in progress; try again when it has finished")
		return
	}
	defer uploading.Unlock()
	extendUploadDeadlines(w, uploadTimeout)
	r.Body = http.MaxBytesReader(w, r.Body, 2*maxSystemUpload+maxManifestUpload+maxUploadFields)
	files, ok := readFields(w, r, map[string]int64{"manifest": maxManifestUpload, "kernel": maxSystemUpload,
		"initramfs": maxSystemUpload, "statement": 4096}, uploadTimeout)
	if !ok {
		return
	}
	manifest, kernel, initramfs := files["manifest"], files["kernel"], files["initramfs"]
	var request intent.Signed
	err := json.Unmarshal(files["statement"], &request)
	if err != nil || len(manifest) == 0 || len(kernel) == 0 || len(initramfs) == 0 {
		fail(w, 400, "multipart", "expected a release's manifest, kernel and initramfs, and a signed statement")
		return
	}
	statement, err := s.verifySystem(request)
	if err != nil {
		fail(w, 403, "statement", err.Error())
		return
	}
	sum := sha256.Sum256(manifest)
	if statement.Component != intent.ComponentRelease || statement.SHA256 != hex.EncodeToString(sum[:]) || statement.Size != int64(len(manifest)) {
		fail(w, 400, "statement", "system update statement does not match the release's manifest")
		return
	}
	if !isBzImage(kernel) || !bootComponents[intent.ComponentGoHost].looksRight(initramfs) {
		fail(w, 400, "file", "expected a Linux bzImage and a gzip-compressed initramfs")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.restarting {
		failRestarting(w)
		return
	}
	if s.result.State == "activating" {
		fail(w, 409, "activation_busy", "wait for the current activation before replacing the node's system")
		return
	}
	if !s.useNonce(statement.Nonce) {
		fail(w, 403, "statement", "system update statement was not signed for this host's current one-time value; read the status and sign again")
		return
	}
	version, err := s.Release(manifest, kernel, initramfs)
	if err != nil {
		fail(w, 400, "release", err.Error())
		return
	}
	err = s.tryFiles(intent.ComponentRelease, releaseFiles(kernel, initramfs))
	if errors.Is(err, syscall.ENOSPC) {
		fail(w, 507, "storage", "the boot disk has no room for the release")
		return
	}
	if err != nil {
		log.Printf("GoHost deploy: store release %s: %v", version, err)
		fail(w, 500, "storage", "could not store the release")
		return
	}
	log.Printf("GoHost deploy: stored release %s; restarting to run it", version)
	writeJSON(w, http.StatusAccepted, map[string]string{"component": intent.ComponentRelease, "version": version})
	time.AfterFunc(restartDelay, s.Restart)
}

// failRestarting answers a request that arrives after the node has agreed to
// restart.
func failRestarting(w http.ResponseWriter) {
	fail(w, 409, "restarting", "the node is restarting")
}

// verifySystem returns the statement if one of the host's keys signed it.
func (s *Server) verifySystem(request intent.Signed) (intent.System, error) {
	err := errors.New("this host has no deploy public key")
	for _, key := range s.signers(keys.ScopeRelease, "") {
		var statement intent.System
		statement, err = request.VerifySystem(key)
		if err == nil {
			return statement, nil
		}
	}
	return intent.System{}, err
}

// replaceBootFile puts data in place of the boot file at name, relative to
// the boot disk, in one step, so that the disk always holds a whole one.
func (s *Server) replaceBootFile(name string, data []byte) error {
	path := filepath.Join(s.Root, name)
	f, err := os.CreateTemp(filepath.Dir(path), upgradePrefix+"*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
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
	err = os.Rename(f.Name(), path)
	if err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// removeAbandonedUpgrades deletes boot files left half written by an upload
// that a restart interrupted. Call it only before uploads are accepted.
func (s *Server) removeAbandonedUpgrades() error {
	var abandoned []string
	for _, dir := range []string{filepath.Dir(bootFile), grubDir, filepath.Join(grubDir, "i386-pc")} {
		found, err := filepath.Glob(filepath.Join(s.Root, dir, upgradePrefix+"*"))
		if err != nil {
			return err
		}
		abandoned = append(abandoned, found...)
	}
	var failures []error
	for _, path := range abandoned {
		log.Printf("GoHost deploy: removing abandoned system file %s", filepath.Base(path))
		failures = append(failures, os.Remove(path))
	}
	return errors.Join(failures...)
}
