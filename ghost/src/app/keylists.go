package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/config"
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
func (client *deployClient) giveRoots(ctx context.Context, secrets string, status deployStatus) (*keyListResult, error) {
	if !exists(keyListPath(secrets)) {
		return nil, nil
	}
	envelope, list, err := readKeyListFile(secrets)
	if err != nil {
		return nil, err
	}
	held, holds := status.KeyLists[list.Name]
	if holds {
		if held >= list.Version {
			return &keyListResult{Name: list.Name, Version: held}, nil
		}
		return client.putKeyList(ctx, keyListRequest{List: envelope})
	}
	roots, err := enrollingRoots(secrets, list)
	if err != nil {
		return nil, err
	}
	return client.putKeyList(ctx, keyListRequest{List: envelope, Roots: roots, Scopes: keys.OperatorScopes})
}

// enrollingRoots returns the roots of list, the key list a node is to be
// given, once it is known to let this machine's deploy key enrol, so that the
// node does not shut it out.
func enrollingRoots(secrets string, list *keys.List) ([]keys.PublicKey, error) {
	deploy, err := loadDeployKey(secrets)
	if err != nil {
		return nil, err
	}
	err = list.Allows(keys.Ed25519Signer(deploy).Public(), keys.ScopeEnrol, "", keyClock())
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
func (client *deployClient) updateKeyList(ctx context.Context, dir string, app config.App, host string, status deployStatus, quiet bool) {
	secrets, err := config.SecretsDir(dir, app)
	if err != nil || !exists(keyListPath(secrets)) {
		return
	}
	envelope, list, err := readKeyListFile(secrets)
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
	result, err := client.putKeyList(ctx, keyListRequest{List: envelope})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghost: could not give %s version %d of the key list: %v\n", host, list.Version, err)
		return
	}
	if !quiet {
		fmt.Printf("%s: now holds version %d of the %s key list\n", host, result.Version, result.Name)
	}
}

func (client *deployClient) putKeyList(ctx context.Context, request keyListRequest) (*keyListResult, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	var result keyListResult
	err = client.request(ctx, http.MethodPut, "/v1/keys", "application/json", bytes.NewReader(body), &result)
	if err != nil {
		return nil, err
	}
	return &result, nil
}

// readKeyListFile reads the key list ghost last signed, and its envelope.
func readKeyListFile(secrets string) (keys.Envelope, *keys.List, error) {
	data, err := os.ReadFile(keyListPath(secrets))
	if errors.Is(err, os.ErrNotExist) {
		return keys.Envelope{}, nil, fmt.Errorf("there is no key list: make a root with ghost root new")
	}
	if err != nil {
		return keys.Envelope{}, nil, err
	}
	var envelope keys.Envelope
	err = json.Unmarshal(data, &envelope)
	if err != nil {
		return keys.Envelope{}, nil, fmt.Errorf("%s: %w", keyListPath(secrets), err)
	}
	roots, err := keys.ListRoots(envelope)
	if err != nil {
		return keys.Envelope{}, nil, fmt.Errorf("%s: %w", keyListPath(secrets), err)
	}
	// A root's expiry does not stop ghost reading the list it signed.
	list, err := keys.AcceptFirst(envelope, roots, time.Time{})
	if err != nil {
		return keys.Envelope{}, nil, fmt.Errorf("%s: %w", keyListPath(secrets), err)
	}
	if list.Name != operatorList {
		return keys.Envelope{}, nil, fmt.Errorf("%s is the %s key list", keyListPath(secrets), list.Name)
	}
	return envelope, list, nil
}
