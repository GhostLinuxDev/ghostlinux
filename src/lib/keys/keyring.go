package keys

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// OperatorScopes bounds the authority granted to an operator's root.
var OperatorScopes = []string{ScopeDeploy, ScopeEnrol, scopeSettings, ScopeRelease}

// A Keyring trusts image deploy keys for all scopes until the first root is
// installed. It then trusts only listed keys within each list's enrolled scopes.
type Keyring struct {
	mu    sync.RWMutex
	image []ed25519.PublicKey
	lists []*trustedList
	// save stores the keyring's state on the node's disk.
	save func([]byte) error
	// clock is the time keys expire against.
	clock func() time.Time
}

// A trustedList is the latest version of one list a node took.
type trustedList struct {
	// Scopes are the most the list's keys may do on this node.
	Scopes   []string `json:"scopes"`
	Envelope Envelope `json:"envelope"`
	// Retain historical deploy keys so removing a key doesn't prevent restarts
	// of existing releases.
	Known []Entry `json:"known"`
	list  *List
}

// keyringState is how a keyring is stored.
type keyringState struct {
	Lists []*trustedList `json:"lists"`
}

// NewKeyring loads image keys and stored lists. Changes take effect only after
// save succeeds.
func NewKeyring(image []ed25519.PublicKey, stored []byte, save func([]byte) error) (*Keyring, error) {
	keyring := &Keyring{image: image, save: save, clock: time.Now}
	if len(stored) == 0 {
		return keyring, nil
	}
	var state keyringState
	err := json.Unmarshal(stored, &state)
	if err != nil {
		return nil, fmt.Errorf("stored keys: %w", err)
	}
	for _, trusted := range state.Lists {
		// Recheck the stored signature to catch corruption.
		list, err := AcceptFirst(trusted.Envelope, rootsOf(trusted.Envelope), time.Time{})
		if err != nil {
			return nil, fmt.Errorf("stored keys: %w", err)
		}
		trusted.list = list
		keyring.lists = append(keyring.lists, trusted)
	}
	return keyring, nil
}

// rootsOf returns the roots an envelope's list names, unchecked.
func rootsOf(envelope Envelope) []PublicKey {
	var list List
	if json.Unmarshal(envelope.Payload, &list) != nil {
		return nil
	}
	var roots []PublicKey
	for _, entry := range list.Keys {
		if slices.Contains(entry.Scopes, ScopeRoot) {
			roots = append(roots, entry.Key)
		}
	}
	return roots
}

// HasRoots reports whether scoped lists have replaced image trust.
func (k *Keyring) HasRoots() bool {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return len(k.lists) != 0
}

// Versions returns the version of each list the node holds, by name.
func (k *Keyring) Versions() map[string]uint64 {
	k.mu.RLock()
	defer k.mu.RUnlock()
	versions := map[string]uint64{}
	for _, trusted := range k.lists {
		versions[trusted.list.Name] = trusted.list.Version
	}
	return versions
}

// TrustedRoots describes list version, scopes and trusted root fingerprints.
type TrustedRoots struct {
	List    string   `json:"list"`
	Version uint64   `json:"version"`
	Roots   []string `json:"roots"`
	Scopes  []string `json:"scopes"`
}

// Roots reports the trusted signers of each list's next version.
func (k *Keyring) Roots() []TrustedRoots {
	k.mu.RLock()
	defer k.mu.RUnlock()
	var trusted []TrustedRoots
	for _, held := range k.lists {
		roots := TrustedRoots{List: held.list.Name, Version: held.list.Version, Scopes: slices.Clone(held.Scopes)}
		for _, root := range rootsOf(held.Envelope) {
			roots.Roots = append(roots.Roots, root.Fingerprint())
		}
		trusted = append(trusted, roots)
	}
	return trusted
}

// Allows checks scope and, for ScopeDeploy, app access.
func (k *Keyring) Allows(key PublicKey, scope, app string) error {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.allows(key, scope, app)
}

func (k *Keyring) allows(key PublicKey, scope, app string) error {
	if len(k.lists) == 0 {
		ed, ok := key.Ed25519()
		if ok && scope != ScopeRoot && containsEd25519(k.image, ed) {
			return nil
		}
		return fmt.Errorf("key %s is not a deploy key this node's image carries", key.Fingerprint())
	}
	err := fmt.Errorf("key %s is in no key list this node holds", key.Fingerprint())
	for _, trusted := range k.lists {
		if _, found := trusted.list.Find(key); !found {
			continue
		}
		if !slices.Contains(trusted.Scopes, scope) {
			err = fmt.Errorf("the %s key list may not %s on this node", trusted.list.Name, scope)
			continue
		}
		err = trusted.list.Allows(key, scope, app, k.clock())
		if err == nil {
			return nil
		}
	}
	return err
}

// Label returns the key's assigned name or "" if unlabeled.
func (k *Keyring) Label(key PublicKey) string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	for _, trusted := range k.lists {
		entry, _ := trusted.list.Find(key)
		if entry.Label != "" {
			return entry.Label
		}
	}
	return ""
}

// Keys returns authorized Ed25519 keys, filtering by app for ScopeDeploy.
func (k *Keyring) Keys(scope, app string) []ed25519.PublicKey {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if len(k.lists) == 0 {
		return slices.Clone(k.image)
	}
	var allowed []ed25519.PublicKey
	for _, trusted := range k.lists {
		for _, entry := range trusted.list.Keys {
			ed, ok := entry.Key.Ed25519()
			if ok && k.allows(entry.Key, scope, app) == nil && !containsEd25519(allowed, ed) {
				allowed = append(allowed, ed)
			}
		}
	}
	return allowed
}

// StartKeys includes removed or expired keys previously authorized to deploy this
// app, for starting stored releases only.
func (k *Keyring) StartKeys(app string) []ed25519.PublicKey {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if len(k.lists) == 0 {
		return slices.Clone(k.image)
	}
	var allowed []ed25519.PublicKey
	for _, trusted := range k.lists {
		if !slices.Contains(trusted.Scopes, ScopeDeploy) {
			continue
		}
		for _, entry := range trusted.Known {
			ed, ok := entry.Key.Ed25519()
			if ok && (len(entry.Apps) == 0 || slices.Contains(entry.Apps, app)) && !containsEd25519(allowed, ed) {
				allowed = append(allowed, ed)
			}
		}
	}
	return allowed
}

// Client requires at least one permission beyond signing lists.
func (k *Keyring) Client(key ed25519.PublicKey) error {
	public := Ed25519Key(key)
	k.mu.RLock()
	defer k.mu.RUnlock()
	if len(k.lists) == 0 {
		return k.allows(public, ScopeDeploy, "")
	}
	for _, trusted := range k.lists {
		entry, found := trusted.list.Find(public)
		if !found || slices.Contains(entry.Scopes, ScopeRoot) {
			continue
		}
		if entry.Expires.IsZero() || k.clock().Before(entry.Expires) {
			return nil
		}
	}
	return fmt.Errorf("key %s is in no key list this node holds, or has expired", public.Fingerprint())
}

// Install establishes initial trust for a named list within scopes after checking
// its root signature. Use Update for existing lists.
func (k *Keyring) Install(scopes []string, roots []PublicKey, envelope Envelope) (*List, error) {
	if len(scopes) == 0 {
		return nil, errors.New("a list needs scopes on this node")
	}
	for _, scope := range scopes {
		if scope == ScopeRoot || !slices.Contains(OperatorScopes, scope) {
			return nil, fmt.Errorf("a list cannot be given the scope %q", scope)
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	list, err := AcceptFirst(envelope, roots, k.clock())
	if err != nil {
		return nil, err
	}
	if k.find(list.Name) != nil {
		return nil, fmt.Errorf("this node already holds the %s key list", list.Name)
	}
	trusted := &trustedList{Scopes: slices.Clone(scopes), Envelope: envelope, list: list}
	trusted.learn(list)
	return list, k.store(append(slices.Clone(k.lists), trusted))
}

// Update accepts newer versions signed by a current root. Equal versions do
// nothing.
func (k *Keyring) Update(envelope Envelope) (*List, bool, error) {
	var unchecked List
	err := json.Unmarshal(envelope.Payload, &unchecked)
	if err != nil {
		return nil, false, fmt.Errorf("invalid key list: %w", err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	trusted := k.find(unchecked.Name)
	if trusted == nil {
		return nil, false, fmt.Errorf("this node holds no %s key list", unchecked.Name)
	}
	if unchecked.Version == trusted.list.Version && bytes.Equal(envelope.Payload, trusted.Envelope.Payload) {
		return trusted.list, false, nil
	}
	list, err := trusted.list.Accept(envelope, k.clock())
	if err != nil {
		return nil, false, err
	}
	next := &trustedList{Scopes: trusted.Scopes, Envelope: envelope, Known: slices.Clone(trusted.Known), list: list}
	next.learn(list)
	lists := slices.Clone(k.lists)
	lists[slices.Index(lists, trusted)] = next
	return list, true, k.store(lists)
}

// store saves lists, and keeps them only once they are saved.
func (k *Keyring) store(lists []*trustedList) error {
	data, err := json.Marshal(keyringState{Lists: lists})
	if err != nil {
		return err
	}
	if k.save != nil {
		err = k.save(data)
		if err != nil {
			return err
		}
	}
	k.lists = lists
	return nil
}

func (k *Keyring) find(name string) *trustedList {
	for _, trusted := range k.lists {
		if trusted.list.Name == name {
			return trusted
		}
	}
	return nil
}

// Preserve prior deploy permissions when learning new app scopes.
func (t *trustedList) learn(list *List) {
	for _, entry := range list.Keys {
		if !slices.Contains(entry.Scopes, ScopeDeploy) {
			continue
		}
		i := slices.IndexFunc(t.Known, func(known Entry) bool { return known.Key.Equal(entry.Key) })
		if i < 0 {
			t.Known = append(t.Known, Entry{Key: entry.Key, Label: entry.Label, Scopes: []string{ScopeDeploy}, Apps: slices.Clone(entry.Apps)})
			continue
		}
		known := &t.Known[i]
		if len(known.Apps) == 0 {
			continue
		}
		if len(entry.Apps) == 0 {
			known.Apps = nil
			continue
		}
		for _, app := range entry.Apps {
			if !slices.Contains(known.Apps, app) {
				known.Apps = append(known.Apps, app)
			}
		}
	}
}

func containsEd25519(list []ed25519.PublicKey, key ed25519.PublicKey) bool {
	for _, item := range list {
		if item.Equal(key) {
			return true
		}
	}
	return false
}
