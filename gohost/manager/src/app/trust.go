//go:build linux

package app

import (
	"encoding/json"
	"log"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/gohost/deploy"
	ipc "github.com/ghostlinuxdev/ghostlinux/src/lib/initcontact"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
)

func loadKeyring() *keys.Keyring {
	m, err := host.call(ipc.Request{Op: ipc.OpKeys})
	if err != nil {
		log.Fatal(err)
	}
	ring, err := keys.NewKeyring(nil, m.Data, nil)
	if err != nil {
		log.Fatal(err)
	}
	return ring
}

func configureTrust(s *deploy.Server) {
	s.Challenge = func() string {
		m, err := host.call(ipc.Request{Op: ipc.OpNonce})
		if err != nil {
			log.Fatal(err)
		}
		return string(m.Data)
	}
	s.Rotate = func(env keys.Envelope) error {
		data, err := json.Marshal(env)
		if err != nil {
			return err
		}
		_, err = host.call(ipc.Request{Op: ipc.OpRotate, Data: data})
		return err
	}
	s.AddRoots = func(data, sig []byte) error {
		q := ipc.Request{Op: ipc.OpRoots, Data: data}
		q.Signed.Signature = sig
		_, err := host.call(q)
		return err
	}
	if s.Keyring.HasRoots() || node == nil {
		return
	}
	log.Print("GoHost manager: no key list, so the node waits to be claimed with the code on its console")
	offer := func() ([]byte, error) {
		m, err := host.call(ipc.Request{Op: ipc.OpOffer, Name: node.Fingerprint()})
		return m.Data, err
	}
	take := func(req claim.Request) (string, error) {
		data, err := json.Marshal(req)
		if err != nil {
			return "", err
		}
		m, err := host.call(ipc.Request{Op: ipc.OpClaim, Data: data})
		return string(m.Data), err
	}
	var err error
	s.Claim, err = deploy.DelegatedClaim(node.Fingerprint(), offer, take)
	if err != nil {
		log.Fatal(err)
	}
}
