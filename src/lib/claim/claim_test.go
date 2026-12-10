package claim

import (
	"testing"
)

func lowIterations(t *testing.T) {
	iterations := Iterations
	Iterations = 1
	t.Cleanup(func() { Iterations = iterations })
}

func TestCodes(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		secret, err := NewCode()
		if err != nil {
			t.Fatal(err)
		}
		code := Console(secret, "3HVAT6NE")
		if len(code) != 21 || code[5] != '-' || code[11] != '-' || code[16] != '-' {
			t.Fatalf("code %q is not in groups of five, five, four and four", code)
		}
		gotSecret, gotCheck, err := Split(code)
		if err != nil || gotSecret != secret || gotCheck != "3HVAT6NE" {
			t.Fatalf("code %q splits into %q and %q: %v", code, gotSecret, gotCheck, err)
		}
		seen[secret] = true
	}
	if len(seen) < 99 {
		t.Fatalf("100 secrets had only %d different", len(seen))
	}
}

func TestSplit(t *testing.T) {
	for typed, want := range map[string]string{
		"7KQ2M-X9D4P-3HVA-T6NE":  "7KQ2MX9D4P 3HVAT6NE",
		"7kq2m x9d4p 3hva t6ne":  "7KQ2MX9D4P 3HVAT6NE",
		"OIL2M-X9D4P-3HVA-T6NE":  "0112MX9D4P 3HVAT6NE",
		" 7kq2mx9d4p3hvat6ne ":   "7KQ2MX9D4P 3HVAT6NE",
		"7KQ2M--X9D4P-3HVAT6NE-": "7KQ2MX9D4P 3HVAT6NE",
	} {
		secret, check, err := Split(typed)
		if err != nil || secret+" "+check != want {
			t.Errorf("Split(%q) = %q, %q, %v; want %q", typed, secret, check, err, want)
		}
	}
	// The secret alone is not enough: ghost needs the check to know the node.
	for _, typed := range []string{"", "7KQ2M-X9D4P", "7KQ2M-X9D4P-3HVA-T6N", "7KQ2M-X9D4P-3HVA-T6NEE", "7KQ2M-X9D4P-3HVA-T6NU", "7KQ2M_X9D4P-3HVA-T6NE"} {
		_, _, err := Split(typed)
		if err == nil {
			t.Errorf("Split(%q) took a code that is not one", typed)
		}
	}
}

func TestMACs(t *testing.T) {
	lowIterations(t)
	salt := make([]byte, SaltSize)
	key, err := Key("7KQ2MX9D4P", salt)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"fingerprint":"SHA256:a"}`)
	other, err := Key("7KQ2MX9D4Q", salt)
	if err != nil {
		t.Fatal(err)
	}
	if Equal(RequestMAC(key, payload), RequestMAC(other, payload)) {
		t.Fatal("another secret gives the same MAC")
	}
	salt[0] = 1
	salted, err := Key("7KQ2MX9D4P", salt)
	if err != nil {
		t.Fatal(err)
	}
	if Equal(RequestMAC(key, payload), RequestMAC(salted, payload)) {
		t.Fatal("another salt gives the same MAC")
	}
	// A request's MAC cannot be sent back as the node's answer.
	if Equal(RequestMAC(key, payload), ReplyMAC(key, payload)) {
		t.Fatal("the request and the reply have the same MAC")
	}
	_, err = Key("7KQ2MX9D4P", salt[:4])
	if err == nil {
		t.Fatal("a short salt was taken")
	}
	_, err = Key("7KQ2M", salt)
	if err == nil {
		t.Fatal("a short secret was taken")
	}
}

func TestCheck(t *testing.T) {
	lowIterations(t)
	key, err := Key("7KQ2MX9D4P", make([]byte, SaltSize))
	if err != nil {
		t.Fatal(err)
	}
	other, err := Key("7KQ2MX9D4Q", make([]byte, SaltSize))
	if err != nil {
		t.Fatal(err)
	}
	check := Check(key, "SHA256:node")
	if len(check) != 8 {
		t.Fatalf("check %q is not eight characters", check)
	}
	_, typed, err := Split(Console("7KQ2MX9D4P", check))
	if err != nil || typed != check {
		t.Fatalf("check %q does not survive the console: %q %v", check, typed, err)
	}
	if Check(key, "SHA256:node") != check {
		t.Fatal("the check changes")
	}
	if Check(key, "SHA256:impostor") == check {
		t.Fatal("another key gives the same check")
	}
	// Without the secret, no key can be ground to give a check ahead of time.
	if Check(other, "SHA256:node") == check {
		t.Fatal("another secret gives the same check")
	}
}
