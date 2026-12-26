package deploy

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim/claimtest"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

// claimNode is a node that holds no roots, with a simulated console
// and a clock the test moves.
type claimNode struct {
	server    *Server
	handler   http.Handler
	authority claimtest.Init
	now       time.Time
}

func newClaimNode(t *testing.T) *claimNode {
	t.Helper()
	iterations := claim.Iterations
	claim.Iterations = 1
	t.Cleanup(func() { claim.Iterations = iterations })
	keyring, err := keys.NewKeyring(nil, nil, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	node := &claimNode{now: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	node.server = &Server{Root: t.TempDir(), Keyring: keyring, Identity: &fakeIdentity{}}
	authority := &node.authority
	authority.Fingerprint = "SHA256:test"
	node.server.Claim, err = DelegatedClaim(authority.Fingerprint, authority.Offer, authority.Take)
	if err != nil {
		t.Fatal(err)
	}
	node.server.Claim.clock = func() time.Time { return node.now }
	node.handler = node.server.Handler()
	return node
}

// offer reads GET /v1/claim, as any client may.
func (n *claimNode) offer(t *testing.T) claim.Offer {
	t.Helper()
	w := call(t, n.handler, http.MethodGet, "/v1/claim", "")
	if w.Code != 200 {
		t.Fatalf("claim offer: %d %s", w.Code, w.Body)
	}
	var offer claim.Offer
	err := json.Unmarshal(w.Body.Bytes(), &offer)
	if err != nil {
		t.Fatal(err)
	}
	return offer
}

// claim sends a claim as ghost makes one, a second after the last.
func (n *claimNode) claim(t *testing.T, client ed25519.PrivateKey, code string, payload claim.Payload) (*httptest.ResponseRecorder, []byte, []byte) {
	t.Helper()
	n.now = n.now.Add(claimInterval)
	secret, _, err := claim.Split(code)
	if err != nil {
		t.Fatal(err)
	}
	key, err := claim.Key(secret, n.offer(t).Salt)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(claim.Request{Payload: data, MAC: claim.RequestMAC(key, data)})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	n.handler.ServeHTTP(w, asClient(httptest.NewRequest(http.MethodPost, "/v1/claim", strings.NewReader(string(body))), client))
	return w, key, data
}

// wrongCode returns a code that is not code.
func wrongCode(code string) string {
	if strings.HasPrefix(code, "0") {
		return "1" + code[1:]
	}
	return "0" + code[1:]
}

func TestDelegatedClaimRequiresInit(t *testing.T) {
	var authority claimtest.Init
	if _, err := DelegatedClaim("node", nil, authority.Take); err == nil {
		t.Fatal("accepted a claim without an offer callback")
	}
	if _, err := DelegatedClaim("node", authority.Offer, nil); err == nil || authority.Offers != 0 {
		t.Fatal("offered a code without a way to accept it")
	}
}

func TestClaim(t *testing.T) {
	node := newClaimNode(t)
	root := testRoot(t)
	stranger := ed25519.NewKeyFromSeed([]byte(strings.Repeat("s", ed25519.SeedSize)))
	rootEntry := keys.Entry{Key: root.Public(), Label: "root", Scopes: []string{keys.ScopeRoot}}
	laptop := keys.Entry{Key: keys.Ed25519Key(testPublic), Label: "laptop", Scopes: keys.DeployScopes}
	list := signList(t, keys.List{Name: "operator", Version: 1, Keys: []keys.Entry{rootEntry, laptop}}, root)
	payload := claim.Payload{Fingerprint: "SHA256:test", Roots: []keys.PublicKey{root.Public()}, Scopes: keys.OperatorScopes, List: list}

	if node.authority.Offers != 1 {
		t.Fatalf("the console showed %d codes at first", node.authority.Offers)
	}
	// The code ends with a check of the node's key that ghost can work out
	// from the secret and the key it reached.
	secret, check, err := claim.Split(node.authority.Code)
	if err != nil {
		t.Fatal(err)
	}
	key, err := claim.Key(secret, node.offer(t).Salt)
	if err != nil {
		t.Fatal(err)
	}
	if claim.Check(key, "SHA256:test") != check || claim.Check(key, "SHA256:other") == check {
		t.Fatal("the console code does not check the node key")
	}
	// Until it is claimed, the node takes any client, and serves it only claims.
	if node.server.AllowClient(stranger.Public().(ed25519.PublicKey)) != nil {
		t.Fatal("an unclaimed node refused a client")
	}
	for _, path := range []string{"/v1/status", "/v1/releases", "/v1/identity"} {
		w := call(t, node.handler, http.MethodGet, path, "")
		if w.Code != 403 || !strings.Contains(w.Body.String(), "not_claimed") {
			t.Fatalf("%s on an unclaimed node: %d %s", path, w.Code, w.Body)
		}
	}

	w := call(t, node.handler, http.MethodPut, "/v1/keys", "{}")
	if w.Code != 403 || !strings.Contains(w.Body.String(), "not_claimed") {
		t.Fatalf("updating keys before claiming: %d %s", w.Code, w.Body)
	}
	w, _, _ = node.claim(t, testKey, wrongCode(node.authority.Code), payload)
	var data []byte
	if w.Code != 403 || node.server.Keyring.HasRoots() {
		t.Fatalf("a wrong code: %d %s", w.Code, w.Body)
	}
	// A second claim within a second is turned away before its code is checked.
	w = httptest.NewRecorder()
	node.handler.ServeHTTP(w, asClient(httptest.NewRequest(http.MethodPost, "/v1/claim", strings.NewReader(`{}`)), testKey))
	if w.Code != 429 {
		t.Fatalf("a claim within a second: %d %s", w.Code, w.Body)
	}

	// The right code for another node key, as a relay would send, is refused.
	relayed := payload
	relayed.Fingerprint = "SHA256:other"
	w, _, _ = node.claim(t, testKey, node.authority.Code, relayed)
	if w.Code != 403 || node.server.Keyring.HasRoots() {
		t.Fatalf("a claim for another node key: %d %s", w.Code, w.Body)
	}
	// So is a list that would shut out the client claiming the node.
	w, _, _ = node.claim(t, stranger, node.authority.Code, payload)
	if w.Code != 403 || node.server.Keyring.HasRoots() {
		t.Fatalf("a claim by a key the list does not let enrol: %d %s", w.Code, w.Body)
	}

	// Only the first attempt, with a wrong code, reached init.
	if node.authority.Attempts != 1 {
		t.Fatalf("init received %d attempts, want 1", node.authority.Attempts)
	}

	// Five wrong codes make a new one, and the old one no longer claims.
	old := node.authority.Code
	for range maxWrongCodes - 1 {
		node.claim(t, testKey, wrongCode(old), payload)
	}
	if node.authority.Offers != 2 || node.authority.Code == old {
		t.Fatalf("after five wrong codes the console showed %d codes", node.authority.Offers)
	}
	w, _, _ = node.claim(t, testKey, old, payload)
	if w.Code != 403 {
		t.Fatalf("the old code: %d %s", w.Code, w.Body)
	}

	w, key, data = node.claim(t, testKey, node.authority.Code, payload)
	if w.Code != 200 || !node.server.Keyring.HasRoots() {
		t.Fatalf("claiming with the code: %d %s", w.Code, w.Body)
	}
	var result claim.Result
	err = json.Unmarshal(w.Body.Bytes(), &result)
	if err != nil {
		t.Fatal(err)
	}
	if result.Name != "operator" || result.Version != 1 || !claim.Equal(result.MAC, claim.ReplyMAC(key, data)) {
		t.Fatalf("the node's answer does not prove it knows the code: %+v", result)
	}

	// Claimed, the node serves its API to the keys in its list alone.
	if node.server.AllowClient(stranger.Public().(ed25519.PublicKey)) == nil {
		t.Fatal("a claimed node took a client in no list")
	}
	if node.server.AllowClient(testPublic) != nil {
		t.Fatal("a claimed node refused its operator")
	}
	status := readStatus(t, node.handler)
	if status.KeyLists[result.Name] != result.Version || len(status.Trust.Lists) != 1 {
		t.Fatalf("status after claim: key lists %v, trust %+v", status.KeyLists, status.Trust)
	}
	if !node.offer(t).Claimed {
		t.Fatal("a claimed node offers to be claimed")
	}
	w = call(t, node.handler, http.MethodPost, "/v1/claim", `{"payload":"e30=","mac":"00"}`)
	if w.Code != 409 {
		t.Fatalf("a second claim: %d %s", w.Code, w.Body)
	}
}

func TestNodeWithRootsTakesNoClaim(t *testing.T) {
	keyring := testKeyring(t, testPublic)
	s := &Server{Root: t.TempDir(), Keyring: keyring}
	handler := s.Handler()
	w := call(t, handler, http.MethodGet, "/v1/claim", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"claimed":true`) {
		t.Fatalf("claim offer from a node with no code: %d %s", w.Code, w.Body)
	}
	w = call(t, handler, http.MethodPost, "/v1/claim", `{"payload":"e30=","mac":"00"}`)
	if w.Code != 409 {
		t.Fatalf("a claim on a node with no code: %d %s", w.Code, w.Body)
	}
	if s.AllowClient(ed25519.NewKeyFromSeed([]byte(strings.Repeat("s", ed25519.SeedSize))).Public().(ed25519.PublicKey)) == nil {
		t.Fatal("a node with no code took a client its image does not carry")
	}
}
