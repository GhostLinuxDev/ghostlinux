package keys

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The scopes a key in a list may have.
const (
	// ScopeRoot signs the next version of the list, and nothing else.
	ScopeRoot = "root"
	// ScopeDeploy deploys, rolls back, restarts and removes apps.
	ScopeDeploy = "deploy"
	// ScopeEnrol enrols nodes and signs their certificates.
	ScopeEnrol = "enrol"
	// scopeSettings changes a node's settings.
	scopeSettings = "settings"
	// ScopeRelease signs releases of the kernel and GoHost.
	ScopeRelease = "release"
)

// scopes lists every scope, in the order they are written.
var scopes = []string{ScopeRoot, ScopeDeploy, ScopeEnrol, scopeSettings, ScopeRelease}

// DeployScopes are the scopes of an operator's deploy key.
var DeployScopes = []string{ScopeDeploy, ScopeEnrol, scopeSettings, ScopeRelease}

// A List is a version of a list of keys, each with its scopes and expiry.
// It is signed by a root in the version before it, and a node takes it only
// in place of a lower version.
type List struct {
	// Name says which list this is a version of, such as "operator".
	Name    string  `json:"name"`
	Version uint64  `json:"version"`
	Keys    []Entry `json:"keys"`
}

// An Entry is one key in a list.
type Entry struct {
	Key PublicKey `json:"key"`
	// Label says whose key it is, such as "laptop" or "ci", for people.
	Label  string   `json:"label,omitempty"`
	Scopes []string `json:"scopes"`
	// Apps limits ScopeDeploy to the apps named. With none, it covers all.
	Apps []string `json:"apps,omitempty"`
	// Expires is when the key stops being allowed. The zero time is never.
	Expires time.Time `json:"expires,omitzero"`
}

// Validate checks that the list is well formed: a name, a version, each key
// once with known scopes, a root's scope only ScopeRoot, and at least one
// root, so that a next version can be signed.
func (l *List) Validate() error {
	if l.Name == "" {
		return errors.New("the key list has no name")
	}
	if l.Version == 0 {
		return errors.New("the key list has no version")
	}
	roots := 0
	for i, entry := range l.Keys {
		if entry.Key.IsZero() {
			return fmt.Errorf("key %d of the list is empty", i+1)
		}
		for _, other := range l.Keys[:i] {
			if other.Key.Equal(entry.Key) {
				return fmt.Errorf("key %s is in the list twice", entry.Key.Fingerprint())
			}
		}
		if len(entry.Scopes) == 0 {
			return fmt.Errorf("key %s has no scope", entry.Key.Fingerprint())
		}
		for j, scope := range entry.Scopes {
			if !slices.Contains(scopes, scope) {
				return fmt.Errorf("key %s has an unknown scope %q", entry.Key.Fingerprint(), scope)
			}
			if slices.Contains(entry.Scopes[:j], scope) {
				return fmt.Errorf("key %s has the scope %q twice", entry.Key.Fingerprint(), scope)
			}
		}
		if slices.Contains(entry.Scopes, ScopeRoot) {
			if len(entry.Scopes) != 1 || len(entry.Apps) != 0 {
				return fmt.Errorf("root %s may sign only key lists", entry.Key.Fingerprint())
			}
			if entry.Key.Algorithm() != algMLDSA65Ed25519 {
				return fmt.Errorf("root %s must be a %s key", entry.Key.Fingerprint(), algMLDSA65Ed25519)
			}
			roots++
		}
		if len(entry.Apps) != 0 && !slices.Contains(entry.Scopes, ScopeDeploy) {
			return fmt.Errorf("key %s names apps but cannot deploy", entry.Key.Fingerprint())
		}
	}
	if roots == 0 {
		return errors.New("the key list has no root to sign its next version")
	}
	return nil
}

// Find returns the entry for key, if the list has one.
func (l *List) Find(key PublicKey) (Entry, bool) {
	for _, entry := range l.Keys {
		if entry.Key.Equal(key) {
			return entry, true
		}
	}
	return Entry{}, false
}

// Allows returns nil if key is in the list, unexpired at now, with scope. For
// ScopeDeploy, app names the app, and a key that names apps must name it.
func (l *List) Allows(key PublicKey, scope, app string, now time.Time) error {
	entry, found := l.Find(key)
	if !found {
		return fmt.Errorf("key %s is not in version %d of the %s key list", key.Fingerprint(), l.Version, l.Name)
	}
	if !entry.Expires.IsZero() && !now.Before(entry.Expires) {
		return fmt.Errorf("key %s expired at %s", key.Fingerprint(), entry.Expires.UTC().Format(time.RFC3339))
	}
	if !slices.Contains(entry.Scopes, scope) {
		return fmt.Errorf("key %s may not %s", key.Fingerprint(), scope)
	}
	if scope == ScopeDeploy && len(entry.Apps) != 0 && !slices.Contains(entry.Apps, app) {
		return fmt.Errorf("key %s may not deploy %q", key.Fingerprint(), app)
	}
	return nil
}

// SignList validates list and signs it with root. Whether the root may sign
// it is for whoever accepts it to check.
func SignList(list List, root Signer) (Envelope, error) {
	err := list.Validate()
	if err != nil {
		return Envelope{}, err
	}
	payload, err := json.Marshal(list)
	if err != nil {
		return Envelope{}, err
	}
	return Seal(keyListPrefix, payload, root)
}

// ListRoots returns the roots that the list in envelope names, unchecked. It
// is for a list whose source is trusted already, such as the operator's own
// file or the one an image carries: AcceptFirst with them then shows it is
// whole and signed by one of them.
func ListRoots(envelope Envelope) ([]PublicKey, error) {
	var list List
	err := json.Unmarshal(envelope.Payload, &list)
	if err != nil {
		return nil, err
	}
	var roots []PublicKey
	for _, entry := range list.Keys {
		if slices.Contains(entry.Scopes, ScopeRoot) {
			roots = append(roots, entry.Key)
		}
	}
	return roots, nil
}

// AcceptFirst returns the list in envelope, for a node or operator that has
// none of its name yet: it must be signed by one of roots, and name that key
// as a root in it.
func AcceptFirst(envelope Envelope, roots []PublicKey, now time.Time) (*List, error) {
	trusted := func(key PublicKey) error {
		if !slices.ContainsFunc(roots, key.Equal) {
			return fmt.Errorf("the key list is signed by %s, which is not a root given", key.Fingerprint())
		}
		return nil
	}
	list, err := openList(envelope, trusted)
	if err != nil {
		return nil, err
	}
	err = list.Allows(envelope.Key, ScopeRoot, "", now)
	if err != nil {
		return nil, fmt.Errorf("the first key list must name its signer as a root: %w", err)
	}
	return list, nil
}

// Accept returns the list in envelope, as the next version of l: of the same
// name, with a higher version, and signed by a root in l unexpired at now.
func (l *List) Accept(envelope Envelope, now time.Time) (*List, error) {
	trusted := func(key PublicKey) error {
		return l.Allows(key, ScopeRoot, "", now)
	}
	next, err := openList(envelope, trusted)
	if err != nil {
		return nil, err
	}
	if next.Name != l.Name {
		return nil, fmt.Errorf("the key list is named %q, not %q", next.Name, l.Name)
	}
	if next.Version <= l.Version {
		return nil, fmt.Errorf("version %d of the %s key list is not newer than version %d", next.Version, l.Name, l.Version)
	}
	return next, nil
}

// openList checks the envelope's signer with trusted and its signature, and
// returns the valid list in it.
func openList(envelope Envelope, trusted func(PublicKey) error) (*List, error) {
	payload, err := envelope.Open(keyListPrefix, trusted)
	if err != nil {
		return nil, err
	}
	var list List
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&list)
	if err != nil {
		return nil, fmt.Errorf("invalid key list: %w", err)
	}
	err = list.Validate()
	if err != nil {
		return nil, err
	}
	return &list, nil
}
