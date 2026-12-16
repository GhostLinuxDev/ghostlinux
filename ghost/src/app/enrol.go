package app

import (
	"context"
	"crypto/tls"

	"encoding/json"

	"errors"
	"fmt"
	"io/fs"
	"net"

	"os"
	"path/filepath"

	"strings"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodecert"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

type enrolOptions struct {
	// names are added to the certificate beside the host's address.
	names string
	// fingerprint is the node key the user read from the host's console.
	fingerprint string
	// code is the claim code the user read from the console of a node that
	// holds no roots.
	code string
	// rekey has an enrolled node make a new key and switch to it with its
	// new certificate.
	rekey bool
	// force has the node take settings whose deploy_from leaves out the
	// address ghost connects from.
	force bool
}

// enrol signs a certificate for a host's own key with the deploy key and
// gives it to the host. Run again, it renews the certificate.
//
// A host that has no certificate from the deploy key cannot be verified, so the
// first time ghost shows the fingerprint of the key the host presents. The
// user checks it against the one on the host's console, as with SSH.
func enrol(dir string, app config.App, options deployOptions, enrolment enrolOptions) error {
	if app.Background() {
		return exit.Usage(fmt.Errorf("%s is a %s; run ghost enrol in the folder of the node's app", app.Name, app.What()))
	}
	// Each host has its own key to check and its own settings.
	if options.host == "" {
		return exit.Usage(fmt.Errorf("ghost enrol needs --host: it enrols one host at a time"))
	}
	host := options.host
	target, err := app.Host(host)
	if err != nil {
		return err
	}
	if options.timeout <= 0 {
		return exit.Usage(fmt.Errorf("--timeout must be positive"))
	}
	if enrolment.rekey && (enrolment.code != "" || enrolment.fingerprint != "") {
		return exit.Usage(errors.New("--rekey is for a host already enrolled, so it takes no --code or --fingerprint"))
	}
	if enrolment.code != "" {
		_, _, err := claim.Split(enrolment.code)
		if err != nil {
			return exit.Usage(fmt.Errorf("--code: %w", err))
		}
	}
	issuer, err := nodecert.NewIssuer(app.Secrets)
	if err != nil {
		return exit.Failed(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), options.timeout)
	defer cancel()

	client, err := nodeclient.New(app, host, target.Address, options.verbose)
	if err != nil {
		return err
	}
	defer client.Close()
	status, err := client.Status(ctx)
	pinned := ""
	var unverified *tls.CertificateVerificationError
	if errors.As(err, &unverified) && enrolment.rekey {
		return fmt.Errorf("%s cannot be verified, so it cannot be rekeyed: run ghost enrol without --rekey first: %w", host, err)
	}
	if errors.As(err, &unverified) {
		pinned, err = client.PresentedFingerprint(ctx, target.Address, enrolment.fingerprint)
		if err != nil {
			return err
		}
		client.Close()
		client.Pin(pinned)
		err = claimOrConfirm(ctx, client, host, app.Secrets, pinned, enrolment)
		if err != nil {
			return err
		}
		status, err = client.Status(ctx)
	}
	if err != nil {
		return err
	}
	// A new node runs no app until this command gives it its settings.
	if status.App != "" && status.App != app.Name {
		return fmt.Errorf("target serves app %q; expected %q", status.App, app.Name)
	}

	gohost, err := config.ReadGohost(dir)
	if err != nil {
		return err
	}
	node, err := nodeSettings(app.Secrets, app.Name, target, gohost)
	if err != nil {
		return exit.Usage(err)
	}
	previous := ""
	if client.Peer != nil {
		previous = identity.Fingerprint(client.Peer.PublicKey)
	}
	requested, names, certificate, outcome, err := nodecert.Install(ctx, client, app.Secrets, app.Name, issuer, target.Address, enrolment.names, status.Nonce, pinned, enrolment.rekey, enrolment.force, node)
	if err != nil {
		return err
	}
	given, err := giveRoots(ctx, client, app.Secrets, status)
	if err != nil {
		return fmt.Errorf("the host took its certificate, but not the key list: %w", err)
	}

	// Connect again with the usual checks, to see the host serve it.
	client.Close()
	verified, err := nodeclient.New(app, host, target.Address, options.verbose)
	if err != nil {
		return err
	}
	defer verified.Close()
	status, err = verified.Status(ctx)
	if err != nil {
		return fmt.Errorf("the host took the certificate but could not then be verified: %w", err)
	}
	if verified.Peer == nil || !verified.Peer.Equal(certificate) {
		return errors.New("the host took the certificate but is serving another")
	}
	if options.asJSON {
		result := map[string]any{
			"host": host, "fingerprint": requested, "names": names, "expires": certificate.NotAfter, "settings": outcome,
		}
		if enrolment.rekey {
			result["previous_fingerprint"] = previous
		}
		if given != nil {
			result["key_list"] = given
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	if enrolment.rekey {
		fmt.Printf("%s switched from node key %s to %s, and deleted the old key\n", host, previous, requested)
	} else {
		fmt.Printf("%s is enrolled: node key %s\n", host, requested)
	}
	if given != nil {
		fmt.Printf("It holds version %d of the %s key list, and trusts only the keys in it.\n", given.Version, given.Name)
	}
	fmt.Printf("Certificate for %s, valid until %s\n", strings.Join(names, ", "), certificate.NotAfter.Format("2 January 2006"))
	switch outcome {
	case "applied":
		fmt.Printf("%s is set up to run %s. Run ghost deploy to put a release on it:\n  ghost deploy --host %s\n", host, app.Name, host)
	case "stored":
		fmt.Printf("%s has new settings, which it applies when it next restarts.\n", host)
	}
	return nil
}

// nodeSettings returns the encoded settings for a host: what ghost.json says
// about it, where GoHost sends its events and with what key, from the app's
// gohost.env, and the CA certificates it needs from the secrets folder.
func nodeSettings(secrets, app string, target config.Host, gohost map[string]string) ([]byte, error) {
	logURL := target.LogURL
	if logURL == "" && !target.Manual {
		logURL = gohost["LOGD_URL"]
	}
	node := settings.Node{App: app, Name: target.Name, LogURL: logURL, Private: target.Private, Debug: target.Debug, RelaxLimits: target.RelaxLimits,
		DeployFrom: target.DeployFrom, UpdateChannel: target.UpdateChannel, UpdateWindow: target.UpdateWindow, UpdateURLs: target.UpdateURLs}
	if target.UpdateCA != "" {
		path := target.UpdateCA
		if !filepath.IsAbs(path) {
			path = filepath.Join(secrets, path)
		}
		ca, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read the update CA: %w", err)
		}
		node.UpdateCA = string(ca)
	}
	node.HTTPS, node.RedirectFrom, node.RedirectPort80 = target.HTTPS, target.RedirectFrom, target.RedirectPort80
	if node.HTTPS == "" {
		host, _, err := net.SplitHostPort(target.Address)
		if err != nil {
			return nil, err
		}
		node.HTTPS = host
	}
	if logURL != "" {
		// Both are optional: a log URL may check no key, and one with a
		// publicly trusted certificate needs no CA.
		ca, err := os.ReadFile(filepath.Join(secrets, "host", "log-ca.pem"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		node.LogKey, node.LogCA = gohost["LOGD_KEY"], string(ca)
	}
	return node.Encode()
}

// servesApp checks that a host runs the app ghost was run in.
func servesApp(host, serves, app string) error {
	if serves == "" {
		return fmt.Errorf("%s has no settings yet; run: ghost enrol --host %s", host, host)
	}
	if serves != app {
		return fmt.Errorf("target serves app %q; expected %q", serves, app)
	}
	return nil
}

// confirmFingerprint returns nil once the key a host presents, with this
// fingerprint, is known to be the node's: it was given with --fingerprint,
// or the user has compared it with the host's console and said yes.
func confirmFingerprint(fingerprint, expected string) error {
	if expected != "" {
		return nil
	}
	answer, err := passphrase.AskLine(fmt.Sprintf("This host has no certificate from the deploy key. It presents the key\n  %s\n"+
		"Its console shows the node's key on a line starting \"GoHost identity: node key\".\n"+
		"Do they match? Type yes to enrol it: ", fingerprint))
	if errors.Is(err, passphrase.ErrNoTerminal) {
		return fmt.Errorf("the host is not enrolled; pass the fingerprint from its console with --fingerprint: %w", err)
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(answer) != "yes" {
		return errors.New("not enrolled: the fingerprint was not confirmed")
	}
	return nil
}
