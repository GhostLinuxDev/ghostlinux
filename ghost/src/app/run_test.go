package app

import (
	"slices"
	"testing"
)

func TestRunArguments(t *testing.T) {
	plain := appConfig{Build: buildConfig{Package: "."}}
	usual := appConfig{Build: buildConfig{Package: "./cmd/web", Tags: []string{"a", "b"}}, Run: []string{"-reload", "."}}
	tests := []struct {
		name   string
		config appConfig
		args   []string
		want   []string
	}{
		{"no arguments", plain, nil, []string{"go", "run", "."}},
		{"arguments go to the app", plain, []string{"keys", "list"}, []string{"go", "run", ".", "keys", "list"}},
		{"usual arguments and tags", usual, nil, []string{"go", "run", "-tags", "a,b", "./cmd/web", "-reload", "."}},
		{"arguments replace the usual ones", usual, []string{"migrate"}, []string{"go", "run", "-tags", "a,b", "./cmd/web", "migrate"}},
	}
	for _, test := range tests {
		got := runArguments(test.config, test.args)
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", test.name, got, test.want)
		}
	}
}

func TestRunEnvironment(t *testing.T) {
	env := []string{"HOME=/home/me"}
	got := runEnvironment(env, "/apps/canary", true)
	want := []string{"HOME=/home/me", "GOHOST_CONFIG_FILE=/apps/canary/secrets/local.env"}
	if !slices.Equal(got, want) {
		t.Errorf("with a secrets/local.env: got %q, want %q", got, want)
	}
	got = runEnvironment(env, "/apps/canary", false)
	if !slices.Equal(got, env) {
		t.Errorf("with no secrets/local.env: got %q, want %q", got, env)
	}
	named := []string{"GOHOST_CONFIG_FILE=/elsewhere/env"}
	got = runEnvironment(named, "/apps/canary", true)
	if !slices.Equal(got, named) {
		t.Errorf("with a config file already named: got %q, want %q", got, named)
	}
}
