package main

import (
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
	trusted "github.com/ghostlinuxdev/ghostlinux/keys"
)

func TestEmbeddedKeyring(t *testing.T) {
	_, err := updates.LoadKeyring(trusted.Operator, trusted.OperatorRoot)
	if err != nil {
		t.Fatal(err)
	}
}
