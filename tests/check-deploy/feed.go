package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

const (
	// feedAddress is where the node reaches the check's release feed. QEMU
	// forwards the node's connections to it to the feed on this machine.
	feedAddress = "10.0.2.100"
	// feedURL is the node's update URL in the check.
	feedURL = "https://" + feedAddress
	// feedChannel is the channel the node follows in the check.
	feedChannel = release.Testing
	// updateTimeout is how long a node has to check its channel, and to
	// restart into a release it fetched, after it boots.
	updateTimeout = 2 * time.Minute
)

// A feed serves releases as the project's download URLs do, over HTTPS with
// a certificate from a CA of the check's own, which the node is given as its
// update CA.
type feed struct {
	mu    sync.Mutex
	files map[string][]byte
	log   io.Writer
}

func (f *feed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	data, ok := f.files[r.URL.Path]
	f.mu.Unlock()
	fmt.Fprintf(f.log, "feed: %s %s found %v\n", r.Method, r.URL.Path, ok)
	if r.Method != http.MethodGet || !ok {
		http.NotFound(w, r)
		return
	}
	w.Write(data)
}

// put replaces the files the feed serves under prefix.
func (f *feed) put(prefix string, files map[string][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for name, data := range files {
		f.files[prefix+name] = data
	}
}

// startFeed starts the release feed on a free port of this machine, and
// writes its CA where ghost can send it to the node.
func (c *checker) startFeed() error {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "check-deploy feed CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: feedAddress},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP(feedAddress)},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	c.feedCA = filepath.Join(c.secrets, "update-ca.pem")
	err = os.WriteFile(c.feedCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	c.feedPort = listener.Addr().(*net.TCPAddr).Port
	c.feed = &feed{files: map[string][]byte{}, log: c.log}
	certificate := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
	server := &http.Server{Handler: c.feed, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}}
	go server.ServeTLS(listener, "", "")
	go func() {
		<-c.ctx.Done()
		server.Close()
	}()
	return nil
}

// feedForward is the option on QEMU's first card that sends the node's
// connections to feedAddress:443 to the feed. The card is restricted, so
// the node can reach nothing else on this machine.
func (c *checker) feedForward() string {
	if c.feedPort == 0 {
		return ""
	}
	return fmt.Sprintf(",guestfwd=tcp:%s:443-cmd:nc 127.0.0.1 %d", feedAddress, c.feedPort)
}

// updateWindow is a window that holds the time now, so that a node installs
// a release as soon as it has staged it.
func updateWindow(now time.Time) string {
	now = now.UTC()
	start := now.Truncate(30 * time.Minute)
	return fmt.Sprintf("%s %02d:%02d", strings.ToLower(now.Weekday().String()[:3]), start.Hour(), start.Minute())
}

// testRelease is a release the check publishes on its feed.
type testRelease struct {
	version           release.Version
	kernel, initramfs []byte
	manifest          []byte
	kernelHash, iHash string
}

// makeRelease builds a release of the image's kernel and boot file, each
// with something after it so that its hash is its own, and signs its
// manifest with the deploy key. A broken release's boot file has an /init
// that cannot run.
func (c *checker) makeRelease(version string, broken bool) (*testRelease, error) {
	v, err := release.ParseVersion(version)
	if err != nil {
		return nil, err
	}
	kernel, err := os.ReadFile(nodeKernel)
	if err != nil {
		return nil, fmt.Errorf("read the node's kernel (run make image first): %w", err)
	}
	kernel = append(kernel, make([]byte, 4096)...)
	copy(kernel[len(kernel)-4096:], "check-deploy release "+version+" "+c.nonce)
	initramfs, err := os.ReadFile(nodeInitramfs)
	if err != nil {
		return nil, fmt.Errorf("read the node's boot file (run make image first): %w", err)
	}
	var extra []byte
	if broken {
		extra, err = initArchive([]byte("not an executable\n"))
	} else {
		extra, err = fileArchive("check-deploy-release", 0100644, []byte(version+"\n"))
	}
	if err != nil {
		return nil, err
	}
	initramfs = append(initramfs, extra...)
	signer, err := c.deploySigner()
	if err != nil {
		return nil, err
	}
	manifest, err := release.SignManifest(release.Manifest{Version: v, Ghost: "v0.1.0", Files: []release.File{
		{Name: "bzImage", SHA256: release.HashFile(kernel), Size: int64(len(kernel))},
		{Name: "initramfs-node.cpio.gz", SHA256: release.HashFile(initramfs), Size: int64(len(initramfs))},
	}}, signer)
	if err != nil {
		return nil, err
	}
	return &testRelease{version: v, kernel: kernel, initramfs: initramfs, manifest: manifest,
		kernelHash: release.HashFile(kernel), iHash: release.HashFile(initramfs)}, nil
}

// deploySigner returns the check's deploy key, which the operator's list
// lets sign releases.
func (c *checker) deploySigner() (keys.Signer, error) {
	seed, err := os.ReadFile(filepath.Join(c.secrets, "deploy", "key"))
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("the check needs a deploy key with no passphrase; run ghost passphrase --remove")
	}
	return keys.Ed25519Signer(ed25519.NewKeyFromSeed(seed)), nil
}

// publish puts a release on the feed, with kernel served in place of its
// own when kernel is not nil, and points the channel at it with revision,
// signed by signer.
func (c *checker) publish(r *testRelease, revision uint64, signer keys.Signer, kernel []byte) error {
	served := r.kernel
	if kernel != nil {
		served = kernel
	}
	c.feed.put("/"+r.version.Tag()+"/", map[string][]byte{
		"manifest.json": r.manifest, "bzImage": served, "initramfs-node.cpio.gz": r.initramfs,
	})
	channel, err := release.SignChannel(release.Channel{Channel: feedChannel, Revision: revision,
		Version: r.version, Manifest: release.HashFile(r.manifest)}, signer)
	if err != nil {
		return err
	}
	c.feed.put("/channels/", map[string][]byte{feedChannel + ".json": channel})
	return nil
}

// waitForUpdates restarts the node, then waits until it has checked its
// channel since, and until done, if it is not nil, says it is finished. A
// node that fetches a release restarts again into it before done is true.
func (c *checker) waitForUpdates(done func(nodeUpdates) bool) (nodeUpdates, error) {
	before, err := c.status()
	if err != nil {
		return nodeUpdates{}, err
	}
	if before.Updates == nil {
		return nodeUpdates{}, errors.New("the node's status has no update client")
	}
	_, err = c.run("restart", "--host", hostName, "--timeout", upgradeTimeout)
	if err != nil {
		return nodeUpdates{}, err
	}
	quiet := *c
	quiet.log = io.Discard
	deadline := time.Now().Add(updateTimeout)
	var last nodeUpdates
	for time.Now().Before(deadline) {
		state, err := quiet.status()
		if err == nil && state.Updates != nil {
			last = *state.Updates
			checked := last.LastCheck != nil && (before.Updates.LastCheck == nil || last.LastCheck.After(*before.Updates.LastCheck))
			if checked && (done == nil || done(last)) {
				fmt.Fprintf(c.log, "updates: %+v\n", last)
				return last, nil
			}
		}
		err = c.pause(time.Second)
		if err != nil {
			return last, err
		}
	}
	return last, fmt.Errorf("the node's updates did not settle in %s: %+v", updateTimeout, last)
}

// checkUpdates points the node at the feed and checks that it upgrades
// itself to a release the channel names, in its window, and that it refuses
// a channel file signed by a key it does not trust, a release whose kernel
// does not match its manifest, and keeps the release it had when a new one
// cannot boot.
func (c *checker) checkUpdates(current, previous string) error {
	first, err := c.makeRelease("2026.01.1", false)
	if err != nil {
		return err
	}
	signer, err := c.deploySigner()
	if err != nil {
		return err
	}
	err = c.publish(first, 1, signer, nil)
	if err != nil {
		return err
	}
	c.updates = true
	err = errors.Join(c.configure("", healthPath), c.sendSettings("stored"))
	if err != nil {
		return fmt.Errorf("update settings: %w", err)
	}
	want := first.version.String()
	updates, err := c.waitForUpdates(func(u nodeUpdates) bool { return u.Running == want })
	if err != nil {
		return err
	}
	err = c.expectAfterRestart(current, previous)
	if err != nil {
		return err
	}
	state, err := c.status()
	if err != nil {
		return err
	}
	if state.Kernel != first.kernelHash || state.Initramfs != first.iHash {
		return fmt.Errorf("the node runs release %s but booted kernel %s and boot file %s", updates.Running, state.Kernel, state.Initramfs)
	}
	c.step("ok  the node fetched release %s from its channel and restarted into it in its window, with its app running", want)

	// A channel file signed by a key the node does not trust.
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	second, err := c.makeRelease("2026.01.2", false)
	if err != nil {
		return err
	}
	err = c.publish(second, 2, keys.Ed25519Signer(private), nil)
	if err != nil {
		return err
	}
	updates, err = c.waitForUpdates(nil)
	if err != nil {
		return err
	}
	if updates.Running != want || updates.Newest != want || updates.Staged != "" || updates.LastSuccess == nil || !updates.LastSuccess.Before(*updates.LastCheck) {
		return fmt.Errorf("a channel file signed by a stranger: %+v", updates)
	}
	c.step("ok  the node refused a channel file signed by a key it does not trust")

	// A release whose kernel is not the one its manifest names.
	wrong := append([]byte(nil), second.kernel...)
	wrong[len(wrong)-1] ^= 1
	err = c.publish(second, 3, signer, wrong)
	if err != nil {
		return err
	}
	updates, err = c.waitForUpdates(nil)
	if err != nil {
		return err
	}
	if updates.Running != want || updates.Newest != second.version.String() || updates.Staged != "" {
		return fmt.Errorf("a kernel that does not match its manifest: %+v", updates)
	}
	c.step("ok  the node refused release %s, whose kernel did not match its manifest", second.version)

	// A release whose boot file cannot run: the node falls back to the
	// release it had, and does not try it again.
	broken, err := c.makeRelease("2026.01.3", true)
	if err != nil {
		return err
	}
	err = c.publish(broken, 4, signer, nil)
	if err != nil {
		return err
	}
	updates, err = c.waitForUpdates(func(u nodeUpdates) bool { return u.Failed == broken.version.String() })
	if err != nil {
		return err
	}
	if updates.Running != want {
		return fmt.Errorf("after falling back from release %s: %+v", broken.version, updates)
	}
	err = c.expectAfterRestart(current, previous)
	if err != nil {
		return err
	}
	c.step("ok  release %s could not boot, and the node fell back to %s with its app running", broken.version, want)
	return nil
}

// nodeUpdates is what a node's status says of its update client.
type nodeUpdates struct {
	Channel     string     `json:"channel"`
	Window      string     `json:"window"`
	Running     string     `json:"running"`
	Newest      string     `json:"newest"`
	Staged      string     `json:"staged"`
	Failed      string     `json:"failed"`
	LastCheck   *time.Time `json:"last_check"`
	LastSuccess *time.Time `json:"last_success"`
}
