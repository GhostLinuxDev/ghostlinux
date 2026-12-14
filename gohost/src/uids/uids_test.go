package uids

import (
	"strconv"
	"strings"
	"sync"
	"testing"
)

// A service's user comes from its name alone, so it is the same on every
// node and after every restart.
func TestServiceUserComesFromTheName(t *testing.T) {
	if uid := ServiceUser("postgresql"); uid != 29184 {
		t.Fatalf("postgresql has user %d, want 29184", uid)
	}
	var first, second Services
	for _, name := range []string{"agent", "other", "postgresql"} {
		one, err := first.For(name)
		if err != nil {
			t.Fatal(err)
		}
		// Another node, which starts its services in another order.
		defer func() {
			two, err := second.For(name)
			if err != nil || two != one {
				t.Errorf("%s: user %d on one node and %d on another, %v", name, one, two, err)
			}
		}()
		again, err := first.For(name)
		if err != nil || again != one || one != ServiceUser(name) {
			t.Fatalf("%s: users %d and %d, %v", name, one, again, err)
		}
		if one == 0 || one == App || one == Proxy || CheckService(one) != nil {
			t.Fatalf("%s was given user %d", name, one)
		}
	}
}

// Two names that give the same user cannot both run on a node.
func TestServicesWithOneUserAreRefused(t *testing.T) {
	// Find a second name with the user of the first.
	first, second := "service-0", ""
	for i := 1; second == ""; i++ {
		name := "service-" + strconv.Itoa(i)
		if ServiceUser(name) == ServiceUser(first) {
			second = name
		}
	}
	var services Services
	uid, err := services.For(first)
	if err != nil {
		t.Fatal(err)
	}
	_, err = services.For(second)
	if err == nil || !strings.Contains(err.Error(), first) || !strings.Contains(err.Error(), "rename") {
		t.Fatalf("%s has the user of %s, %d: got %v", second, first, uid, err)
	}
	// The first keeps its user.
	again, err := services.For(first)
	if err != nil || again != uid {
		t.Fatalf("user %d, %v", again, err)
	}
}

func TestConcurrentServicesGetTheirUsers(t *testing.T) {
	var services Services
	var group sync.WaitGroup
	seen := make([]int, 50)
	for i := range seen {
		group.Add(1)
		go func() {
			defer group.Done()
			seen[i], _ = services.For("worker")
		}()
	}
	group.Wait()
	for _, uid := range seen {
		if uid != ServiceUser("worker") {
			t.Fatalf("worker was given user %d", uid)
		}
	}
}

// Only a plain number in the range starts a service. Root and the app's
// user are refused in every spelling.
func TestParse(t *testing.T) {
	for _, text := range []string{"20000", "20001", "29999"} {
		uid, err := Parse(text)
		if err != nil || strconv.Itoa(uid) != text {
			t.Errorf("Parse(%q) = %d, %v", text, uid, err)
		}
	}
	for _, text := range []string{
		"", "0", "00", "-1", "root", "65534", "19999", "30000", "4294967296", "18446744073709551616",
		"020000", "+20000", " 20000", "20000 ", "20000\n", "0x4e20", "2e4", "20000.0", "20,000",
	} {
		uid, err := Parse(text)
		if err == nil || uid != 0 {
			t.Errorf("Parse(%q) = %d, want an error", text, uid)
		}
	}
}
