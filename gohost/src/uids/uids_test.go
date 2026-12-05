package uids

import (
	"strconv"
	"sync"
	"testing"
)

func TestEachServiceHasItsOwnUser(t *testing.T) {
	var services Services
	agent, err := services.For("agent")
	if err != nil {
		t.Fatal(err)
	}
	other, err := services.For("other")
	if err != nil {
		t.Fatal(err)
	}
	again, err := services.For("agent")
	if err != nil {
		t.Fatal(err)
	}
	if agent != FirstService || other != FirstService+1 || again != agent {
		t.Fatalf("users %d, %d and %d again", agent, other, again)
	}
	for _, uid := range []int{agent, other} {
		if uid == 0 || uid == App || CheckService(uid) != nil {
			t.Fatalf("a service was given user %d", uid)
		}
	}
}

func TestUsersRunOut(t *testing.T) {
	var services Services
	for i := range LastService - FirstService + 1 {
		uid, err := services.For("service-" + strconv.Itoa(i))
		if err != nil || uid != FirstService+i {
			t.Fatalf("service %d: user %d, %v", i, uid, err)
		}
	}
	uid, err := services.For("one-more")
	if err == nil {
		t.Fatalf("a service past the range was given user %d", uid)
	}
	// One that already has a user keeps it.
	uid, err = services.For("service-0")
	if err != nil || uid != FirstService {
		t.Fatalf("user %d, %v", uid, err)
	}
}

func TestConcurrentServicesGetDifferentUsers(t *testing.T) {
	var services Services
	var group sync.WaitGroup
	seen := make([]int, 50)
	for i := range seen {
		group.Add(1)
		go func() {
			defer group.Done()
			seen[i], _ = services.For("service-" + strconv.Itoa(i))
		}()
	}
	group.Wait()
	users := map[int]bool{}
	for _, uid := range seen {
		if users[uid] || CheckService(uid) != nil {
			t.Fatalf("user %d was given twice, or is outside the range", uid)
		}
		users[uid] = true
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
