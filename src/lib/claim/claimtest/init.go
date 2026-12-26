// Package claimtest simulates the init callbacks used by the manager and
// Ghost enrolment tests. The deploy server keeps its own keyring.
package claimtest

import (
	"errors"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/claim"
)

// Init holds the console code and counts calls across the manager boundary.
type Init struct {
	Fingerprint      string
	Code             string
	Offers, Attempts int
	key              []byte
}

func (i *Init) Offer() ([]byte, error) {
	code, err := claim.NewCode()
	if err != nil {
		return nil, err
	}
	salt, err := claim.NewSalt()
	if err != nil {
		return nil, err
	}
	key, err := claim.Key(code, salt)
	if err != nil {
		return nil, err
	}
	i.key = key
	i.Code = claim.Console(code, claim.Check(key, i.Fingerprint))
	i.Offers++
	return salt, nil
}

func (i *Init) Take(req claim.Request) (string, error) {
	i.Attempts++
	if i.key == nil || !claim.Equal(req.MAC, claim.RequestMAC(i.key, req.Payload)) {
		return "", errors.New("wrong code")
	}
	reply := claim.ReplyMAC(i.key, req.Payload)
	i.key = nil
	return reply, nil
}
