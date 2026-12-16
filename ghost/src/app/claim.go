package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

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
