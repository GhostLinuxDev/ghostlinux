package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/hosts"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodecert"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/passphrase"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/identity"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/settings"
)

// ghost enrol
// Signs a certificate for a host's own key with the deploy key and gives it
// to the host. Run again, it renews the certificate.
//
// A host that has no certificate from the deploy key cannot be verified, so the
// first time ghost shows the fingerprint of the key the host presents. The
// user checks it against the one on the host's console, as with SSH.
func runEnrol(dir string, app config.App, options hosts.Options, enrolment enrolOptions) error {
	if app.Background() {
		return exit.Usage(fmt.Errorf("%s is a %s; run ghost enrol in the folder of the node's app", app.Name, app.What()))
	}
	// Each host has its own key to check and its own settings.
	if options.Host == "" {
		return exit.Usage(fmt.Errorf("ghost enrol needs --host: it enrols one host at a time"))
	}
	host := options.Host
	target, err := app.Host(host)
	if err != nil {
		return err
	}
	if options.Timeout <= 0 {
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
	ctx, cancel := context.WithTimeout(context.Background(), options.Timeout)
	defer cancel()

	client, err := nodeclient.New(app, host, target.Address, options.Verbose)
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
	given, err := client.GiveRoots(ctx, app.Secrets, status)
	if err != nil {
		return fmt.Errorf("the host took its certificate, but not the key list: %w", err)
	}

	// Connect again with the usual checks, to see the host serve it.
	client.Close()
	verified, err := nodeclient.New(app, host, target.Address, options.Verbose)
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
	if options.JSON {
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

// claimOrConfirm makes sure a host that ghost cannot verify yet, which
// presents the key with fingerprint, is the node the user means. A node that
// holds no roots is claimed with the code from its console, which proves it
// is the node on that console. Any other is checked against its console's
// fingerprint, as SSH does. client is pinned to fingerprint.
func claimOrConfirm(ctx context.Context, client *nodeclient.Client, host, secrets, fingerprint string, enrolment enrolOptions) error {
	var offer claim.Offer
	err := client.Request(ctx, http.MethodGet, "/v1/claim", "", nil, &offer)
	if err != nil {
		// A GoHost from before claims has no such route, and holds roots.
		var failed nodeclient.StatusError
		if !errors.As(err, &failed) || failed.Status != http.StatusNotFound {
			return err
		}
		offer.Claimed = true
	}
	if offer.Claimed {
		if enrolment.code != "" {
			fmt.Fprintf(os.Stderr, "ghost: %s has been claimed already, so its code is not needed\n", host)
		}
		return confirmFingerprint(fingerprint, enrolment.fingerprint)
	}
	if enrolment.code == "" {
		return exit.Usage(fmt.Errorf("%s holds no roots, and waits to be claimed: run ghost enrol --host %s --code with the claim code on its console", host, host))
	}
	result, err := claimNode(ctx, client, secrets, fingerprint, enrolment.code, offer)
	if err != nil {
		return err
	}
	fmt.Printf("%s is claimed with the code from its console, and holds version %d of the %s key list.\n", host, result.Version, result.Name)
	return nil
}

// claimNode gives a node that waits to be claimed the operator's roots and
// key list, with a MAC under code over the node key ghost saw, and checks the
// node's answer proves that it knows the code too. It first checks that the
// key with fingerprint gives the check in the code, and sends nothing that
// depends on the code to one that does not: something posing as the node
// would search the MAC for the code offline.
func claimNode(ctx context.Context, client *nodeclient.Client, secrets, fingerprint, code string, offer claim.Offer) (*claim.Result, error) {
	if !config.Exists(keylist.Path(secrets)) {
		return nil, exit.Failed(errors.New("there is no key list to claim the node with: make a root with ghost root new"))
	}
	envelope, list, err := keylist.Read(secrets)
	if err != nil {
		return nil, err
	}
	roots, err := keylist.EnrollingRoots(secrets, list)
	if err != nil {
		return nil, err
	}
	secret, check, err := claim.Split(code)
	if err != nil {
		return nil, exit.Usage(fmt.Errorf("--code: %w", err))
	}
	key, err := claim.Key(secret, offer.Salt)
	if err != nil {
		return nil, err
	}
	if !claim.Equal(claim.Check(key, fingerprint), check) {
		return nil, fmt.Errorf("the host presents key %s, which is not the node whose console shows this code: check the code, or something between may be posing as the node. Nothing was sent", fingerprint)
	}
	payload, err := json.Marshal(claim.Payload{Fingerprint: fingerprint, Roots: roots, Scopes: keys.OperatorScopes, List: envelope})
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(claim.Request{Payload: payload, MAC: claim.RequestMAC(key, payload)})
	if err != nil {
		return nil, err
	}
	var result claim.Result
	err = client.Request(ctx, http.MethodPost, "/v1/claim", "application/json", bytes.NewReader(body), &result)
	if err != nil {
		return nil, err
	}
	if !claim.Equal(result.MAC, claim.ReplyMAC(key, payload)) {
		return nil, errors.New("the host took the claim, but did not prove it knows the code: it may not be the node whose console you read, so do not use it, and wipe the node")
	}
	return &result, nil
}
