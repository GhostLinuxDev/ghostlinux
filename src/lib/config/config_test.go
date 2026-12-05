package config

import (
	"os"
	"path/filepath"
	"strings"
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

func TestGetPEM(t *testing.T) {
	pem := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	// As base64 prints it, wrapped over lines, and with spaces around.
	t.Setenv("TEST_PEM", " LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUIKLS0tLS1FTkQgQ0VSVElG\n SUNBVEUtLS0tLQo= ")
	got, err := GetPEM("TEST_PEM")
	if err != nil || string(got) != pem {
		t.Errorf("got %q, %v, want %q", got, err, pem)
	}

	got, err = GetPEM("TEST_PEM_MISSING")
	if err != nil || got != nil {
		t.Errorf("a missing PEM gave %q, %v", got, err)
	}

	t.Setenv("TEST_PEM_BAD", "not base64!")
	_, err = GetPEM("TEST_PEM_BAD")
	if err == nil || !strings.Contains(err.Error(), "TEST_PEM_BAD is not base64") {
		t.Errorf("bad base64 gave %v", err)
	}
}
