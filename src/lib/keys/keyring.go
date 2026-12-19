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

// OperatorScopes are what an operator's root covers on a node it enrols:
// everything but releases from the project.
var OperatorScopes = []string{ScopeDeploy, ScopeEnrol, scopeSettings, ScopeRelease}

// A Keyring is what a node trusts. Until the node is given a root, it trusts
// the deploy keys its image carries with every scope, as nodes did before
// roots. Once given one, it trusts only the keys in its lists, each within
// the scopes the list was given at enrolment.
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
	// Known is every key that may deploy that any version taken named. A
	// release already on the node may be started if one of them signed it,
	// so removing a key does not stop the apps it deployed.
	Known []Entry `json:"known"`
	list  *List
}

// keyringState is how a keyring is stored.
type keyringState struct {
	Lists []*trustedList `json:"lists"`
}

// NewKeyring returns the keyring of a node whose image carries image, and
// whose disk holds stored, empty if it has none. save is called with the new
// state whenever it changes, and the change is kept only if it succeeds.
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
		// The node checked each list as it took it. Checking that a root in
		// it signed it again catches a damaged file.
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

// HasRoots reports whether the node has been given a root, and so no longer
// trusts its image's keys.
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

// TrustedRoots is one list a node holds: its name and version, the
// fingerprints of the roots that may sign its next version, and the scopes
// the node gave it.
type TrustedRoots struct {
	List    string   `json:"list"`
	Version uint64   `json:"version"`
	Roots   []string `json:"roots"`
	Scopes  []string `json:"scopes"`
}

// Roots returns, for each list the node holds, the roots it trusts to sign
// that list's next version, as ghost status reports them.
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

// Allows returns nil if key may act with scope, for app when scope is
// ScopeDeploy.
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

// Label returns what the node's lists call key, such as "laptop", or "" if
// they give it no label, as for a key the image carries.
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

// Keys returns the Ed25519 keys that may act with scope, for app when scope
// is ScopeDeploy, to check a signature by one of them.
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

// StartKeys returns the Ed25519 keys whose signature on a release of app
// already on the node lets it start: any key that may deploy it in a version
// of a list the node took, removed or expired since or not.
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

// Client returns nil if key may connect to the deploy API: if it may do
// anything at all on the node but sign a list.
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

// Install gives the node a list it has none of by that name, signed by one of
// roots, which the node then trusts within scopes. Once a node has a list
// of a name, only a later version of it, through Update, can change it.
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

// Update takes the next version of a list the node holds. It is accepted only
// if a root in the version the node holds signed it, and its version is
// higher. A version the node already holds is no change, and no error.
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

// learn adds the keys of list that may deploy to those known, or widens the
// apps of one already known.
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
