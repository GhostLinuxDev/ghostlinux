package tokens

import (
	"strings"
	"testing"
	"time"
)

func TestNewAndFind(t *testing.T) {
	secret, line, err := New("alice", "push=*:admin")
	if err != nil {
		t.Fatal(err)
	}
	name, value, _ := strings.Cut(line, "=")
	if name != "GIT_TOKEN_alice" || strings.Contains(line, secret) {
		t.Fatalf("line %q", line)
	}
	tokens, err := Parse(map[string]string{name: value, "OTHER": "x"})
	if err != nil {
		t.Fatal(err)
	}
	token, ok := Find(tokens, secret, time.Now())
	if !ok || token.Name != "alice" || !token.Admin || !token.CanPush("any/repo") {
		t.Fatalf("found %v %+v", ok, token)
	}
	_, ok = Find(tokens, secret+"x", time.Now())
	if ok {
		t.Fatal("another secret was accepted")
	}
}

func TestRights(t *testing.T) {
	secret, line, err := New("ci", "read=website,tools/a:push=tools/b:expires=2027-12-31")
	if err != nil {
		t.Fatal(err)
	}
	name, value, _ := strings.Cut(line, "=")
	tokens, err := Parse(map[string]string{name: value})
	if err != nil {
		t.Fatal(err)
	}
	before := time.Date(2027, 12, 31, 23, 59, 0, 0, time.UTC)
	token, ok := Find(tokens, secret, before)
	if !ok {
		t.Fatal("the token did not work on its last day")
	}
	if !token.CanRead("website") || !token.CanRead("tools/b") || token.CanRead("other") {
		t.Error("read rights")
	}
	if token.CanPush("website") || !token.CanPush("tools/b") || token.Admin {
		t.Error("push rights")
	}
	_, ok = Find(tokens, secret, before.Add(time.Hour))
	if ok {
		t.Error("the token worked after it expired")
	}
}

func TestParseRefusesBadLines(t *testing.T) {
	good := "sha256:" + strings.Repeat("ab", 32)
	for name, value := range map[string]string{
		"GIT_TOKEN_a":   "md5:00",
		"GIT_TOKEN_b":   "sha256:abcd",
		"GIT_TOKEN_c":   good + ":push=../x",
		"GIT_TOKEN_d":   good + ":expires=soon",
		"GIT_TOKEN_e":   good + ":admin=yes",
		"GIT_TOKEN_f":   good + ":write=*",
		"GIT_TOKEN_g-h": good,
		"GIT_TOKEN_":    good,
		"GIT_TOKEN_i":   good + ":read=Upper",
		"GIT_TOKEN_j":   good + ":read=a/b/c",
	} {
		_, err := Parse(map[string]string{name: value})
		if err == nil {
			t.Errorf("%s=%s was accepted", name, value)
		}
	}
}
