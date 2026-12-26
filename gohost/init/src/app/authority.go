//go:build linux

package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/gohost/init/src/bootdisk"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/bootfiles"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/storage"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/release"
)

const (
	ringFile  = bootdisk.Root + "/keys.json"
	bootState = bootdisk.Root + "/gohost/system.json"
)

func (a *authority) open(b ipc.Boot) error {
	stored, err := os.ReadFile(ringFile)
	if err != nil {
		return err
	}
	a.ring, err = keys.NewKeyring(nil, stored, func(data []byte) error {
		if len(data) > ipc.MaxMessage/2 {
			return errors.New("keyring too large")
		}
		return storage.WriteFile(ringFile, ".keys-*", data)
	})
	if err != nil {
		return err
	}
	data, err := os.ReadFile("/run/private/deploy/keys.json")
	if err == nil {
		if err = a.image(data); err != nil {
			log.Printf("GoHost init: image key list: %v", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err = os.ReadFile(bootState)
	if errors.Is(err, os.ErrNotExist) {
		// Only the old, root-run GoHost could have written this file before
		// migration. Once system.json exists it is the sole version authority.
		if err = a.migrate(b); err != nil {
			return err
		}
	} else if err == nil {
		if err = json.Unmarshal(data, &a.bootPolicy); err != nil {
			return err
		}
	} else {
		return err
	}
	if builtTag != "" {
		v, err := release.ParseVersion(strings.TrimPrefix(builtTag, "r"))
		if err != nil {
			return err
		}
		if b.Tried {
			a.Pending = v
		} else if v.Compare(a.Version) > 0 {
			a.Version = v
		}
	}
	if !b.Tried {
		a.Pending = release.Version{}
	}
	if a.Channels == nil {
		a.Channels = map[string]release.Channel{}
	}
	return a.save()
}

func (a *authority) migrate(b ipc.Boot) error {
	data, err := os.ReadFile(bootdisk.Root + "/updates/state.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	type installed struct {
		Version           release.Version
		Kernel, Initramfs string
	}
	var old struct {
		Installed, Trying *installed
		Revisions         map[string]uint64
	}
	if err := json.Unmarshal(data, &old); err != nil {
		return nil
	}
	if old.Installed != nil {
		a.Version = old.Installed.Version
	}
	if t := old.Trying; b.Tried && t != nil && t.Kernel == b.Kernel && t.Initramfs == b.Initramfs {
		a.Pending = t.Version
	}
	a.Revisions = old.Revisions
	return nil
}

func (a *authority) image(data []byte) error {
	var env keys.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return err
	}
	roots, err := keys.ListRoots(env)
	if err != nil {
		return err
	}
	list, err := keys.AcceptFirst(env, roots, time.Time{})
	if err != nil {
		return err
	}
	if version, ok := a.ring.Versions()[list.Name]; !ok {
		_, err = a.ring.Install(keys.OperatorScopes, roots, env)
	} else if version < list.Version {
		_, _, err = a.ring.Update(env)
	}
	return err
}

func (a *authority) save() error {
	data, err := json.Marshal(a.bootPolicy)
	if err != nil {
		return err
	}
	return storage.WriteFile(bootState, ".system-*", data)
}

func (a *authority) confirm() error {
	if err := (bootfiles.Store{Root: bootdisk.Root}).ConfirmTry(); err != nil {
		return err
	}
	if a.Pending.Compare(a.Version) > 0 {
		a.Version = a.Pending
	}
	a.Pending = release.Version{}
	return a.save()
}

func (a *authority) handle(q ipc.Request, in io.Reader, m *ipc.Message) error {
	switch q.Op {
	case "keys":
		data, err := os.ReadFile(ringFile)
		m.Data = data
		return err
	case "rotate":
		var env keys.Envelope
		if err := json.Unmarshal(q.Data, &env); err != nil {
			return err
		}
		_, _, err := a.ring.Update(env)
		return err
	case "offer":
		if a.ring.HasRoots() || len(q.Name) > 128 {
			return errors.New("invalid claim offer")
		}
		code, err := claim.NewCode()
		if err != nil {
			return err
		}
		salt, err := claim.NewSalt()
		if err != nil {
			return err
		}
		key, err := claim.Key(code, salt)
		if err != nil {
			return err
		}
		a.key, a.fingerprint, a.attempts = key, q.Name, 0
		text := claim.Console(code, claim.Check(key, q.Name))
		fmt.Fprintf(log.Writer(), "GoHost claim: claim code %s. Claim this node with:\n  ghost enrol --host <host> --code %s\n", text, text)
		m.Data = salt
		return nil
	case "claim":
		if a.ring.HasRoots() || a.key == nil || a.attempts >= 5 {
			return errors.New("no claim available")
		}
		var req claim.Request
		if err := json.Unmarshal(q.Data, &req); err != nil {
			return err
		}
		if !claim.Equal(req.MAC, claim.RequestMAC(a.key, req.Payload)) {
			a.attempts++
			return errors.New("wrong code")
		}
		var p claim.Payload
		if json.Unmarshal(req.Payload, &p) != nil || p.Fingerprint != a.fingerprint {
			return errors.New("wrong identity")
		}
		if _, err := a.ring.Install(p.Scopes, p.Roots, p.List); err != nil {
			return err
		}
		m.Data = []byte(claim.ReplyMAC(a.key, req.Payload))
		a.key = nil
		return nil
	case "nonce":
		var n [16]byte
		rand.Read(n[:])
		a.nonce = hex.EncodeToString(n[:])
		m.Data = []byte(a.nonce)
		return nil
	case "roots":
		if a.nonce == "" {
			return errors.New("missing enrolment challenge")
		}
		for _, key := range a.ring.Keys(keys.ScopeEnrol, "") {
			if ed25519.Verify(key, keys.RootsMessage(a.nonce, q.Data), q.Signed.Signature) {
				var p keys.Grant
				if err := json.Unmarshal(q.Data, &p); err != nil {
					return err
				}
				_, err := a.ring.Install(p.Scopes, p.Roots, p.List)
				return err
			}
		}
		return errors.New("additional roots need a signed grant from ghost enrol")
	case "channel":
		named, err := release.OpenChannel(q.Data, a.ring)
		if err != nil {
			return err
		}
		prev := a.Channels[named.Channel]
		if named.Revision == prev.Revision && named.Manifest == prev.Manifest {
			return nil
		}
		if named.Revision < a.Revisions[named.Channel] {
			return errors.New("channel revision predates migration")
		}
		if err = named.Follows(named.Channel, prev.Revision); err != nil {
			return err
		}
		a.Channels[named.Channel] = *named
		return a.save()
	case "install":
		if q.KernelSize < 1 || q.KernelSize > ipc.MaxImage || q.InitramfsSize < 1 || q.InitramfsSize > ipc.MaxImage {
			return errors.New("invalid image sizes")
		}
		k, i := make([]byte, q.KernelSize), make([]byte, q.InitramfsSize)
		if _, err := io.ReadFull(in, k); err != nil {
			return err
		}
		if _, err := io.ReadFull(in, i); err != nil {
			return err
		}
		return a.install(q, k, i)
	}
	return errors.New("unknown manager operation")
}

// Stage only the same in-memory bytes checked against the signed manifest.
// No path, digest, or verification result supplied by manager is trusted.
func (a *authority) install(q ipc.Request, k, i []byte) error {
	v, err := a.checkPair(q, k, i)
	if err != nil {
		return err
	}
	a.Pending = v
	if err = a.save(); err != nil {
		return err
	}
	return (bootfiles.Store{Root: bootdisk.Root}).Stage(k, i)
}
