package release

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

func hybrid(t *testing.T, letter string) *keys.HybridKey {
	t.Helper()
	key, err := keys.NewHybridKey(bytes.Repeat([]byte(letter), keys.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func edSigner(letter string) keys.Signer {
	return keys.Ed25519Signer(ed25519.NewKeyFromSeed(bytes.Repeat([]byte(letter), ed25519.SeedSize)))
}

// maintainers returns version of the maintainer list, with root and each of
// maintainers allowed to sign releases.
func maintainers(version uint64, root keys.Signer, maintainers ...keys.Signer) keys.List {
	list := keys.List{Name: MaintainersList, Version: version}
	list.Keys = append(list.Keys, keys.Entry{Key: root.Public(), Label: "project root", Scopes: []string{keys.ScopeRoot}})
	for _, maintainer := range maintainers {
		list.Keys = append(list.Keys, keys.Entry{Key: maintainer.Public(), Scopes: []string{keys.ScopeRelease, keys.ScopeDeploy}})
	}
	return list
}

func signMaintainers(t *testing.T, list keys.List, root keys.Signer) []byte {
	t.Helper()
	data, err := SignMaintainers(list, root)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

var (
	kernel = []byte("a kernel")
	gohost = []byte("a GoHost initramfs")
)

func testManifest(version string) Manifest {
	return Manifest{
		Version: mustVersion(version),
		Ghost:   "v0.4.1",
		Files: []File{
			{Name: "bzImage", SHA256: HashFile(kernel), Size: int64(len(kernel))},
			{Name: "initramfs-node.cpio.gz", SHA256: HashFile(gohost), Size: int64(len(gohost))},
		},
	}
}

func mustVersion(text string) Version {
	version, err := ParseVersion(text)
	if err != nil {
		panic(err)
	}
	return version
}

func signManifest(t *testing.T, manifest Manifest, signer keys.Signer) []byte {
	t.Helper()
	data, err := SignManifest(manifest, signer)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func signChannel(t *testing.T, channel Channel, signer keys.Signer) []byte {
	t.Helper()
	data, err := SignChannel(channel, signer)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// projectNode returns the keyring of a node enrolled with the project root,
// whose maintainer list names maintainer.
func projectNode(t *testing.T, root keys.Signer, maintainer keys.Signer) *keys.Keyring {
	t.Helper()
	keyring, err := keys.NewKeyring(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = InstallMaintainers(keyring, root.Public(), signMaintainers(t, maintainers(1, root, maintainer), root))
	if err != nil {
		t.Fatalf("InstallMaintainers: %v", err)
	}
	return keyring
}

func TestProjectRelease(t *testing.T) {
	root, alice := hybrid(t, "r"), hybrid(t, "a")
	keyring := projectNode(t, root, alice)

	manifestFile := signManifest(t, testManifest("2026.04.3"), alice)
	channelFile := signChannel(t, Channel{Channel: Stable, Revision: 7, Version: mustVersion("2026.04.3"), Manifest: HashFile(manifestFile)}, alice)

	channel, err := OpenChannel(channelFile, keyring)
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	if !channel.Signer.Equal(alice.Public()) || channel.Revision != 7 {
		t.Fatalf("got %+v", channel)
	}
	err = channel.Follows(Stable, 6)
	if err != nil {
		t.Fatalf("Follows: %v", err)
	}
	if channel.Follows(Stable, 7) == nil || channel.Follows(Testing, 0) == nil {
		t.Fatal("took a replayed channel file or another channel's")
	}
	manifest, err := channel.OpenManifest(manifestFile, keyring)
	if err != nil {
		t.Fatalf("OpenManifest: %v", err)
	}
	if !manifest.Signer.Equal(alice.Public()) || manifest.Version.String() != "2026.04.3" || len(manifest.Files) != 2 {
		t.Fatalf("got %+v", manifest)
	}
	err = manifest.Check("bzImage", bytes.NewReader(kernel))
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	// Another manifest validly signed is refused, as the channel names
	// another.
	other := signManifest(t, testManifest("2026.04.3"), hybrid(t, "a"))
	other = append(other, '\n')
	_, err = channel.OpenManifest(other, keyring)
	if err == nil {
		t.Fatal("took a manifest the channel does not name")
	}
	// A channel naming a version its manifest is not of.
	wrong := *channel
	wrong.Version = mustVersion("2026.04.4")
	_, err = wrong.OpenManifest(manifestFile, keyring)
	if err == nil {
		t.Fatal("took a manifest of another version")
	}

	// A manifest is not a channel file, nor a channel file a manifest.
	_, err = OpenChannel(manifestFile, keyring)
	if err == nil {
		t.Fatal("read a manifest as a channel file")
	}
	_, err = OpenManifest(channelFile, keyring)
	if err == nil {
		t.Fatal("read a channel file as a manifest")
	}

	// The project's keys may sign releases and nothing else on the node,
	// though the list gives the maintainer the deploy scope.
	if keyring.Allows(alice.Public(), keys.ScopeDeploy, "demo") == nil {
		t.Fatal("a maintainer may deploy")
	}
}

func TestReleaseRefused(t *testing.T) {
	root, alice := hybrid(t, "r"), hybrid(t, "a")
	keyring := projectNode(t, root, alice)
	manifest := testManifest("2026.04.3")

	// The project root signs only key lists.
	_, err := OpenManifest(signManifest(t, manifest, root), keyring)
	if err == nil {
		t.Fatal("took a manifest signed by the root")
	}
	// A key in no list.
	_, err = OpenManifest(signManifest(t, manifest, hybrid(t, "m")), keyring)
	if err == nil {
		t.Fatal("took a manifest signed by an unknown key")
	}

	// A manifest whose payload was changed after it was signed.
	var envelope keys.Envelope
	err = json.Unmarshal(signManifest(t, manifest, alice), &envelope)
	if err != nil {
		t.Fatal(err)
	}
	envelope.Payload = bytes.Replace(envelope.Payload, []byte("v0.4.1"), []byte("v0.4.2"), 1)
	changed, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = OpenManifest(changed, keyring)
	if err == nil {
		t.Fatal("took a changed manifest")
	}

	// A signed manifest that is not valid.
	envelope, err = keys.Seal(keys.ReleasePrefix, []byte(`{"version":"2026.04.3","ghost":"v0.4.1","files":[]}`), alice)
	if err != nil {
		t.Fatal(err)
	}
	invalid, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = OpenManifest(invalid, keyring)
	if err == nil {
		t.Fatal("took a manifest with no files")
	}

	_, err = OpenManifest([]byte("not json"), keyring)
	if err == nil {
		t.Fatal("read a file that is not JSON")
	}
}

func TestReleaseFieldsFromNewerReleases(t *testing.T) {
	root, alice := hybrid(t, "r"), hybrid(t, "a")
	keyring := projectNode(t, root, alice)
	payload := `{"version":"2027.01.01","ghost":"v0.5.0","files":[{"name":"bzImage","sha256":"` + HashFile(kernel) + `","size":8,"arch":"amd64"}],"notes":"new"}`
	envelope, err := keys.Seal(keys.ReleasePrefix, []byte(payload), alice)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = OpenManifest(data, keyring)
	if err != nil {
		t.Fatalf("a field this release does not know: %v", err)
	}
}

func TestMaintainerList(t *testing.T) {
	root, alice, bob := hybrid(t, "r"), hybrid(t, "a"), hybrid(t, "b")
	keyring := projectNode(t, root, alice)
	byAlice := signManifest(t, testManifest("2026.04.3"), alice)
	byBob := signManifest(t, testManifest("2026.04.3"), bob)
	_, err := OpenManifest(byBob, keyring)
	if err == nil {
		t.Fatal("took a release by a maintainer not yet in the list")
	}

	// Version 2 replaces Alice with Bob.
	second := signMaintainers(t, maintainers(2, root, bob), root)
	list, changed, err := UpdateMaintainers(keyring, second)
	if err != nil || !changed || list.Version != 2 {
		t.Fatalf("UpdateMaintainers: %v, %v", changed, err)
	}
	_, err = OpenManifest(byBob, keyring)
	if err != nil {
		t.Fatalf("Bob's release: %v", err)
	}
	_, err = OpenManifest(byAlice, keyring)
	if err == nil {
		t.Fatal("took a release by a removed maintainer")
	}

	_, changed, err = UpdateMaintainers(keyring, second)
	if err != nil || changed {
		t.Fatalf("the same version again: %v, %v", changed, err)
	}
	_, _, err = UpdateMaintainers(keyring, signMaintainers(t, maintainers(1, root, alice), root))
	if err == nil {
		t.Fatal("took an older maintainer list")
	}
	// A list signed by a maintainer, not a root.
	_, _, err = UpdateMaintainers(keyring, signMaintainers(t, maintainers(3, bob, alice), bob))
	if err == nil {
		t.Fatal("took a maintainer list a maintainer signed")
	}
	// A list of another name cannot stand in for maintainers.json.
	operator := maintainers(3, root, alice)
	operator.Name = "operator"
	envelope, err := keys.SignList(operator, root)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = UpdateMaintainers(keyring, data)
	if err == nil || !strings.Contains(err.Error(), "named") {
		t.Fatalf("took another list as maintainers.json: %v", err)
	}
	_, err = SignMaintainers(operator, root)
	if err == nil {
		t.Fatal("signed another list as maintainers.json")
	}
}

func TestOperatorOnlyNode(t *testing.T) {
	operatorRoot, laptop := hybrid(t, "o"), edSigner("l")
	projectRoot, alice := hybrid(t, "r"), hybrid(t, "a")
	keyring, err := keys.NewKeyring(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	list := keys.List{Name: "operator", Version: 1, Keys: []keys.Entry{
		{Key: operatorRoot.Public(), Scopes: []string{keys.ScopeRoot}},
		{Key: laptop.Public(), Scopes: keys.DeployScopes},
	}}
	envelope, err := keys.SignList(list, operatorRoot)
	if err != nil {
		t.Fatal(err)
	}
	_, err = keyring.Install(keys.OperatorScopes, []keys.PublicKey{operatorRoot.Public()}, envelope)
	if err != nil {
		t.Fatal(err)
	}

	// The operator's deploy key may sign the releases it pushes.
	_, err = OpenManifest(signManifest(t, testManifest("2026.04.3"), laptop), keyring)
	if err != nil {
		t.Fatalf("the operator's release: %v", err)
	}
	// The project's are refused, and so is its maintainer list.
	_, err = OpenManifest(signManifest(t, testManifest("2026.04.3"), alice), keyring)
	if err == nil {
		t.Fatal("took the project's release without its root")
	}
	_, _, err = UpdateMaintainers(keyring, signMaintainers(t, maintainers(2, projectRoot, alice), projectRoot))
	if err == nil {
		t.Fatal("took a maintainer list without the project root")
	}
	// Enrolling with the project root needs its list signed by that root.
	_, err = InstallMaintainers(keyring, projectRoot.Public(), signMaintainers(t, maintainers(1, operatorRoot, alice), operatorRoot))
	if err == nil {
		t.Fatal("installed a maintainer list signed by another root")
	}
}
