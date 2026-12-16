package app

import (
	"bytes"
	"context"
	"encoding/json"

	"fmt"
	"net/http"
	"os"
	"slices"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/nodeclient"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// keyListRequest is the body of PUT /v1/keys.
type keyListRequest struct {
	List   keys.Envelope    `json:"list"`
	Roots  []keys.PublicKey `json:"roots,omitempty"`
	Scopes []string         `json:"scopes,omitempty"`
}

// keyListResult says what a node did with a key list.
type keyListResult struct {
	Name    string `json:"name"`
	Version uint64 `json:"version"`
	Changed bool   `json:"changed"`
}

// giveRoots gives a node the operator's roots and key list, if this machine
// has a list and the node has none. The node then trusts only the list, so
// it must name the deploy key ghost connects with, which the node checks. A
// node that holds the list already is sent a newer version, if there is one.
func giveRoots(ctx context.Context, client *nodeclient.Client, secrets string, status nodeclient.Status) (*keyListResult, error) {
	if !exists(keylist.Path(secrets)) {
		return nil, nil
	}
	envelope, list, err := keylist.Read(secrets)
	if err != nil {
		return nil, err
	}
	held, holds := status.KeyLists[list.Name]
	if holds {
		if held >= list.Version {
			return &keyListResult{Name: list.Name, Version: held}, nil
		}
		return putKeyList(ctx, client, keyListRequest{List: envelope})
	}
	roots, err := enrollingRoots(secrets, list)
	if err != nil {
		return nil, err
	}
	return putKeyList(ctx, client, keyListRequest{List: envelope, Roots: roots, Scopes: keys.OperatorScopes})
}

// enrollingRoots returns the roots of list, the key list a node is to be
// given, once it is known to let this machine's deploy key enrol, so that the
// node does not shut it out.
func enrollingRoots(secrets string, list *keys.List) ([]keys.PublicKey, error) {
	deploy, err := signing.Load(secrets)
	if err != nil {
		return nil, err
	}
	err = list.Allows(keys.Ed25519Signer(deploy).Public(), keys.ScopeEnrol, "", keylist.Clock())
	if err != nil {
		return nil, fmt.Errorf("the key list does not let this machine's deploy key enrol, so the node would shut it out: %w", err)
	}
	var roots []keys.PublicKey
	for _, entry := range list.Keys {
		if slices.Contains(entry.Scopes, keys.ScopeRoot) {
			roots = append(roots, entry.Key)
		}
	}
	return roots, nil
}

// updateKeyList sends a node that holds the operator's key list the version
// this machine has, if it is newer. A deploy matters more than the list, so
// a failure is only reported.
func updateKeyList(ctx context.Context, client *nodeclient.Client, secrets string, host string, status nodeclient.Status, quiet bool) {
	if !exists(keylist.Path(secrets)) {
		return
	}
	envelope, list, err := keylist.Read(secrets)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghost: could not read the key list: %v\n", err)
		return
	}
	held, holds := status.KeyLists[list.Name]
	if !holds {
		return
	}
	if held > list.Version {
		fmt.Fprintf(os.Stderr, "ghost: %s holds version %d of the %s key list, newer than this machine's version %d\n", host, held, list.Name, list.Version)
		return
	}
	if held == list.Version {
		return
	}
	result, err := putKeyList(ctx, client, keyListRequest{List: envelope})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghost: could not give %s version %d of the key list: %v\n", host, list.Version, err)
		return
	}
	if !quiet {
		fmt.Printf("%s: now holds version %d of the %s key list\n", host, result.Version, result.Name)
	}
}

func putKeyList(ctx context.Context, client *nodeclient.Client, request keyListRequest) (*keyListResult, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	var result keyListResult
	err = client.Request(ctx, http.MethodPut, "/v1/keys", "application/json", bytes.NewReader(body), &result)
	if err != nil {
		return nil, err
	}
	return &result, nil
}
