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
	// maxSystemUpload bounds a boot file. A node's initramfs is about 7 MiB
	// and its kernel about 2 MiB, which leaves them room to grow, as raising
	// it takes a new GoHost on every node.
	maxSystemUpload = 32 << 20
	// kernelTry and bootTry are the new kernel and initramfs that GRUB
	// boots once, together, in place of kernelFile and bootFile.
	kernelTry = "boot/bzImage.try"
	bootTry   = "boot/initramfs.try.cpio.gz"
)

// isSystemPair reports whether kernel is an x86 bzImage, starting with the
// boot sector and the setup header that GRUB's linux command reads, and
// initramfs is compressed with gzip, as every initramfs the build makes is.
func isSystemPair(kernel, initramfs []byte) bool {
	return len(kernel) > 0x206 && kernel[0x1fe] == 0x55 && kernel[0x1ff] == 0xaa && string(kernel[0x202:0x206]) == "HdrS" &&
		bytes.HasPrefix(initramfs, []byte{0x1f, 0x8b})
}

// RestartDelay is how long the node waits to restart after accepting a boot
// file or a restart, so that its answer reaches ghost first. Tests shorten it.
var RestartDelay = 250 * time.Millisecond

// Booted returns the SHA-256 of the kernel and the initramfs on the disk at
// root that the node started from: the new ones when tried, as the kernel
// command line says. Read them at boot, before the deploy API can replace
// them.
func Booted(root string, tried bool) (kernel, initramfs string, err error) {
	kernelPath, bootPath := kernelFile, bootFile
	if tried {
		kernelPath, bootPath = kernelTry, bootTry
	}
	kernel, err = fileHash(filepath.Join(root, kernelPath))
	if err != nil {
		return "", "", fmt.Errorf("the kernel: %w", err)
	}
	initramfs, err = fileHash(filepath.Join(root, bootPath))
	if err != nil {
		return "", "", fmt.Errorf("the boot file: %w", err)
	}
	return kernel, initramfs, nil
}

// grubEnv returns GRUB's environment block, with try=release set when try,
// for GRUB to boot the new kernel and initramfs once. The block is always
// 1024 bytes.
func grubEnv(try bool) []byte {
	block := []byte("# GRUB Environment Block\n")
	if try {
		block = append(block, "try="+intent.ComponentRelease+"\n"...)
	}
	return append(block, bytes.Repeat([]byte("#"), 1024-len(block))...)
}

// ConfirmTry makes the new kernel and initramfs the node booted its current
// ones, once the node is up on them. Call it at boot when the kernel command
// line says GRUB tried them. Until then, the next boot runs the current ones.
func (s *Server) ConfirmTry() error {
	uploading.Lock()
	defer uploading.Unlock()
	for _, file := range [][2]string{{kernelTry, kernelFile}, {bootTry, bootFile}} {
		err := os.Rename(filepath.Join(s.Root, file[0]), filepath.Join(s.Root, file[1]))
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
		err = s.replaceBootFile(grubEnvFile, grubEnv(false))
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

var (
	errNotSystemPair = errors.New("expected a Linux bzImage and a gzip-compressed initramfs")
	errRestarting    = errors.New("the node is restarting")
	errActivating    = errors.New("an activation is in progress")
)

// canTry returns why the node cannot try a new kernel and initramfs now, or
// nil if it can. Call it with uploading and s.mu held.
func (s *Server) canTry(kernel, initramfs []byte) error {
	if !isSystemPair(kernel, initramfs) {
		return errNotSystemPair
	}
	if s.restarting {
		return errRestarting
	}
	if s.result.State == "activating" {
		return errActivating
	}
	return nil
}

// tryPair writes kernel and initramfs where GRUB boots them once, together,
// sets GRUB to, and restarts the node after RestartDelay, so an answer can
// reach the client first. Call it with uploading and s.mu held, after canTry.
func (s *Server) tryPair(name string, kernel, initramfs []byte) error {
	err := s.replaceBootFile(kernelTry, kernel)
	if err != nil {
		return err
	}
	err = s.replaceBootFile(bootTry, initramfs)
	if err != nil {
		return err
	}
	err = s.replaceBootFile(grubEnvFile, grubEnv(true))
	if err != nil {
		return err
	}
	s.restarting = true
	log.Printf("GoHost deploy: stored %s; restarting to run it", name)
	time.AfterFunc(RestartDelay, s.Restart)
	return nil
}

// TryRelease puts a release's kernel and initramfs in place for GRUB to boot
// once together, and restarts the node, as the update client asks in the
// node's window. It refuses while an upload or an activation is under way.
func (s *Server) TryRelease(kernel, initramfs []byte) error {
	if !uploading.TryLock() {
		return errors.New("an upload is in progress")
	}
	defer uploading.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.canTry(kernel, initramfs)
	if err != nil {
		return err
	}
	return s.tryPair("a release's kernel and initramfs", kernel, initramfs)
}

// maxManifestUpload bounds a release's manifest.
const maxManifestUpload = 256 << 10

// upgradeRelease installs a project release or a local build that ghost
// upgrade sends: its signed manifest, its kernel and its initramfs, which the
// node boots once together. It is the only way to replace a node's system: the
// kernel and GoHost are built and tested as a pair, and go together. A
// statement signed for this host's one-time value names the manifest, so the
// upload cannot be replayed or sent to another host, and Release checks the
// manifest's own signature, that a release is newer than the node runs, and
// the files against it. The node keeps its current files until it is up on
// the new ones; if they do not boot, the next boot runs the current ones.
func (s *Server) upgradeRelease(w http.ResponseWriter, r *http.Request) {
	if !uploading.TryLock() {
		fail(w, 409, "upload_busy", "another upload is in progress; try again when it has finished")
		return
	}
	defer uploading.Unlock()
	timeout := uploadWaitFor(2 * maxSystemUpload)
	extendUploadDeadlines(w, timeout)
	r.Body = http.MaxBytesReader(w, r.Body, 2*maxSystemUpload+maxManifestUpload+maxUploadFields)
	sizes := map[string]int64{"manifest": maxManifestUpload, "kernel": maxSystemUpload, "initramfs": maxSystemUpload, "statement": 4096}
	limits := &fieldLimits{sizes: sizes, timeout: timeout}
	files, ok := readFields(w, r, limits)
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
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.canTry(kernel, initramfs)
	switch {
	case errors.Is(err, errNotSystemPair):
		fail(w, 400, "file", err.Error())
		return
	case errors.Is(err, errRestarting):
		failRestarting(w)
		return
	case err != nil:
		fail(w, 409, "activation_busy", "wait for the current activation before replacing the node's system")
		return
	}
	if !s.useNonce(statement.Nonce) {
		fail(w, 403, "statement", "system update statement was not signed for this host's current one-time value; read the status and sign again")
		return
	}
	name, err := s.Release(manifest, kernel, initramfs)
	if err != nil {
		fail(w, 400, "release", err.Error())
		return
	}
	err = s.tryPair(name, kernel, initramfs)
	if errors.Is(err, syscall.ENOSPC) {
		fail(w, 507, "storage", "the boot disk has no room for the release")
		return
	}
	if err != nil {
		log.Printf("GoHost deploy: store %s: %v", name, err)
		fail(w, 500, "storage", "could not store the release")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"component": intent.ComponentRelease, "release": name})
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
