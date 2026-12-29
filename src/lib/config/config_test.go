package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParse(t *testing.T) {
	got := Parse("# comment\n\nLOG_URL = https://logs.example \nAPI_KEY=\"abc=\"\nEMPTY=\nQUOTE='it''s'\nnot a setting\n=novalue\n")
	want := map[string]string{"LOG_URL": "https://logs.example", "API_KEY": "abc=", "EMPTY": "", "QUOTE": "it''s"}
	if len(got) != len(want) {
		t.Fatalf("parsed %v, want %v", got, want)
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s = %q, want %q", name, got[name], value)
		}
	}
}

func TestGetPrefersFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "env")
	err := os.WriteFile(path, []byte("FROM_FILE=file\nBOTH=file\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(FileVariable, path)
	t.Setenv("BOTH", "environment")
	t.Setenv("FROM_ENV", "environment")
	if Get("FROM_FILE") != "file" || Get("BOTH") != "file" || Get("FROM_ENV") != "environment" || Get("MISSING") != "" {
		t.Fatalf("got %q %q %q %q", Get("FROM_FILE"), Get("BOTH"), Get("FROM_ENV"), Get("MISSING"))
	}
}
