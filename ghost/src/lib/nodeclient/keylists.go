package nodeclient

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"os"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/keylist"
	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/signing"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// KeyListRequest is the body of PUT /v1/keys.
type KeyListRequest struct {
	Grant  []byte           `json:"grant,omitempty"`
	List   keys.Envelope    `json:"list"`
	Roots  []keys.PublicKey `json:"roots,omitempty"`
	Scopes []string         `json:"scopes,omitempty"`
}

// KeyListResult says what a node did with a key list.
type KeyListResult struct {
	Name    string `json:"name"`
	Version uint64 `json:"version"`
	Changed bool   `json:"changed"`
}

// GiveRoots gives a node the operator's roots and key list, if this machine
// has a list and the node has none. The node then trusts only the list, so
// it must name the deploy key ghost connects with, which the node checks. A
// node that holds the list already is sent a newer version, if there is one.
func (client *Client) GiveRoots(ctx context.Context, secrets string, status Status) (*KeyListResult, error) {
	_, err := os.Stat(keylist.Path(secrets))
	if err != nil {
		return nil, nil
	}
	envelope, list, err := keylist.Read(secrets)
	if err != nil {
		return nil, err
	}
	held, holds := status.KeyLists[list.Name]
	if holds {
		if held >= list.Version {
			return &KeyListResult{Name: list.Name, Version: held}, nil
		}
		return client.PutKeyList(ctx, KeyListRequest{List: envelope})
	}
	roots, err := keylist.EnrollingRoots(secrets, list)
	if err != nil {
		return nil, err
	}
	key, err := signing.Load(secrets)
	if err != nil {
		return nil, err
	}
	grant := keys.Grant{List: envelope, Roots: roots, Scopes: keys.OperatorScopes}
	data, err := json.Marshal(grant)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(key, keys.RootsMessage(status.Nonce, data))
	return client.PutKeyList(ctx, KeyListRequest{List: envelope, Roots: roots, Scopes: keys.OperatorScopes, Grant: sig})
}

// UpdateKeyList sends a node that holds the operator's key list the version
// this machine has, if it is newer. A deploy matters more than the list, so
// a failure is only reported.
func (client *Client) UpdateKeyList(ctx context.Context, secrets string, host string, status Status, quiet bool) {
	_, err := os.Stat(keylist.Path(secrets))
	if err != nil {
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
	result, err := client.PutKeyList(ctx, KeyListRequest{List: envelope})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghost: could not give %s version %d of the key list: %v\n", host, list.Version, err)
		return
	}
	if !quiet {
		fmt.Printf("%s: now holds version %d of the %s key list\n", host, result.Version, result.Name)
	}
}

// PutKeyList gives the node a key list, and the roots and scopes to trust
// it with if it holds none.
func (client *Client) PutKeyList(ctx context.Context, request KeyListRequest) (*KeyListResult, error) {
	var result KeyListResult
	err := client.RequestJSON(ctx, http.MethodPut, "/v1/keys", request, &result)
	if err != nil {
		return nil, err
	}
	return &result, nil
}
