package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
)

// The directory name identifies both the source in testdata and the deployed fixture.
type deployFixture struct {
	dir, kind string
}

func (c *checker) prepareFixture(f deployFixture) error {
	secrets := filepath.Join(f.dir, "secrets")
	err := os.MkdirAll(secrets, 0700)
	if err != nil {
		return err
	}
	node := map[string]any{"address": net.JoinHostPort("127.0.0.1", strconv.Itoa(c.deployPort))}
	config := map[string]any{
		"schema": 1, "name": filepath.Base(f.dir), "kind": f.kind,
		"hosts": map[string]any{hostName: node}, "secrets": c.secrets,
	}
	if f.kind == "service" {
		config["health"] = map[string]string{"timeout": serviceSettle}
	}
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(secrets, "ghost.json"), data, 0600)
}

// Keep the built release ID so rollback checks can identify a rejected release.
func (c *checker) deployFixture(f deployFixture, extraFlags string) (string, string, error) {
	c.build++
	label := fmt.Sprintf("%s-%c%d", c.nonce, f.kind[0], c.build)
	ldflags := "-s -w -X main.build=" + label
	if extraFlags != "" {
		ldflags += " " + extraFlags
	}
	err := f.writeMakefile(ldflags)
	if err != nil {
		return "", "", err
	}
	manifest, err := c.buildIn(f.dir)
	if err != nil {
		return "", "", err
	}
	if manifest.Kind != f.kind {
		return "", "", fmt.Errorf("the %s's manifest has kind %q", f.kind, manifest.Kind)
	}
	_, err = c.ghost.Run(c.ctx, c.log, f.dir, "deploy", "--host", hostName, "--no-build")
	return manifest.Release, label, err
}

func (f deployFixture) writeMakefile(ldflags string) error {
	source, err := filepath.Abs(filepath.Join("tests", "check-deploy", "testdata", filepath.Base(f.dir)))
	if err != nil {
		return err
	}
	return writeMakefile(f.dir, source, ldflags)
}
