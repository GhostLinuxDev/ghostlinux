package config

import (
	"strings"
	"testing"

	"github.com/ghostlinuxdev/ghostlinux/ghost/src/lib/exit"
)

// A host must be one in ghost.json.
func TestHost(t *testing.T) {
	app := App{Hosts: map[string]Host{"production": {Address: "a:1"}}}
	host, err := app.Host("production")
	if err != nil || host.Address != "a:1" {
		t.Fatalf("production = %+v, %v", host, err)
	}
	for _, name := range []string{"missing", ""} {
		_, err = app.Host(name)
		if exit.Code(err) != exit.CodeUsage {
			t.Errorf("host %q: %v", name, err)
		}
	}
}

// With no host named a command acts on every host that is not marked manual,
// in name order, and --host names one, which may be manual.
func TestTargets(t *testing.T) {
	app := App{Hosts: map[string]Host{
		"production": {Address: "a:1"},
		"api2":       {Address: "b:1"},
		"local":      {Address: "c:1", Manual: true},
	}}
	names, err := app.Targets("")
	if err != nil || strings.Join(names, " ") != "api2 production" {
		t.Fatalf("every host = %q, %v", names, err)
	}
	names, err = app.Targets("local")
	if err != nil || strings.Join(names, " ") != "local" {
		t.Fatalf("a manual host named = %q, %v", names, err)
	}
	_, err = app.Targets("missing")
	if exit.Code(err) != exit.CodeUsage {
		t.Fatalf("a host not in ghost.json: %v", err)
	}
	manual := App{Hosts: map[string]Host{"local": {Address: "c:1", Manual: true}}}
	_, err = manual.Targets("")
	if exit.Code(err) != exit.CodeUsage {
		t.Fatalf("only manual hosts: %v", err)
	}
}
