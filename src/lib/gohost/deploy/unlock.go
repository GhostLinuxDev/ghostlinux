package deploy

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/keys"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/ratelimit"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/unlock"
)

// The limits on the knocks of ghost unlock.
const (
	// knockSkew is how far a knock's time may be from the node's.
	knockSkew = 2 * time.Minute
	// knocksPerAddress and knocksPerMinute bound the signatures the node
	// checks, from one address and from all.
	knocksPerAddress = 5
	knocksPerMinute  = 600
	// maxUnlocked is how many addresses may be let in at once, and
	// maxNonces how many knocks the node remembers, to refuse each again.
	maxUnlocked = 64
	maxNonces   = 4096
)

// Unlocks lets the addresses of signed knocks reach the deploy API for a
// while, past deploy_from.
type Unlocks struct {
	Keyring *keys.Keyring
	// App returns the app the node runs, which a knock is signed for, or
	// "" if it runs none yet.
	App func() string
	// Unlocked is told of each address let in, by which key and until when.
	Unlocked func(address netip.Addr, key string, until time.Time)

	clock func() time.Time

	mu         sync.Mutex
	open       map[netip.Addr]time.Time
	nonces     map[[unlock.NonceSize]byte]time.Time
	perAddress *ratelimit.Limiter
	all        *ratelimit.Limiter
	logged     time.Time
}

// NewUnlocks returns Unlocks that checks knocks against keyring, for the app
// that app returns.
func NewUnlocks(keyring *keys.Keyring, app func() string) *Unlocks {
	return &Unlocks{
		Keyring: keyring, App: app, clock: time.Now,
		open:       map[netip.Addr]time.Time{},
		nonces:     map[[unlock.NonceSize]byte]time.Time{},
		perAddress: ratelimit.New(knocksPerAddress, time.Minute),
		all:        ratelimit.New(knocksPerMinute, time.Minute),
	}
}

// Allows reports whether a knock let address in, and it has not yet expired.
func (u *Unlocks) Allows(address netip.Addr) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	until, ok := u.open[address.Unmap()]
	return ok && u.clock().Before(until)
}

// Serve takes knocks from conn until it is closed. It never answers.
func (u *Unlocks) Serve(conn net.PacketConn) {
	// One byte more than a knock, so that a longer datagram is not cut to
	// the length of one.
	buffer := make([]byte, unlock.Size+1)
	for {
		n, from, err := conn.ReadFrom(buffer)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		remote, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		err = u.Take(buffer[:n], remote.AddrPort().Addr())
		if err != nil {
			u.logRefusal(remote.String(), err)
		}
	}
}

// Take lets from in if packet is a knock signed for the node's app by a key
// that may deploy it, made within knockSkew of now, and not seen before.
func (u *Unlocks) Take(packet []byte, from netip.Addr) error {
	knock, err := unlock.Parse(packet)
	if err != nil {
		// Junk is dropped without a word.
		return nil
	}
	from = from.Unmap()
	now := u.clock()
	app := u.App()
	if app == "" {
		return errors.New("the node runs no app yet")
	}
	if knock.Time.Before(now.Add(-knockSkew)) || knock.Time.After(now.Add(knockSkew)) {
		return fmt.Errorf("the knock was made at %s, too far from the node's time", knock.Time.UTC().Format(time.RFC3339))
	}
	if knock.Duration < time.Minute || knock.Duration > unlock.MaxDuration {
		return errors.New("the knock asks for longer than an unlock may last")
	}
	key := keys.Ed25519Key(knock.Key)
	err = u.Keyring.Allows(key, keys.ScopeDeploy, app)
	if err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.perAddress.Check(from.String(), now) != 0 || u.all.Check("", now) != 0 {
		return errors.New("too many knocks")
	}
	u.forget(now)
	if _, seen := u.nonces[knock.Nonce]; seen {
		return errors.New("the knock was sent before")
	}
	if len(u.nonces) >= maxNonces {
		return errors.New("too many knocks to remember")
	}
	if _, open := u.open[from]; !open && len(u.open) >= maxUnlocked {
		return errors.New("too many addresses are unlocked")
	}
	if !knock.Verify(app) {
		return errors.New("the knock's signature does not check")
	}
	u.nonces[knock.Nonce] = knock.Time.Add(knockSkew)
	until := now.Add(knock.Duration)
	if until.After(u.open[from]) {
		u.open[from] = until
	}
	if u.Unlocked != nil {
		u.Unlocked(from, key.Fingerprint(), u.open[from])
	}
	return nil
}

// forget drops the unlocks that have expired, and the nonces of knocks too
// old to be taken again. The caller holds mu.
func (u *Unlocks) forget(now time.Time) {
	for address, until := range u.open {
		if !now.Before(until) {
			delete(u.open, address)
		}
	}
	for nonce, until := range u.nonces {
		if now.After(until) {
			delete(u.nonces, nonce)
		}
	}
}

// logRefusal logs a refused knock, at most once in each connectionLogInterval.
func (u *Unlocks) logRefusal(from string, err error) {
	u.mu.Lock()
	quiet := u.clock().Sub(u.logged) < connectionLogInterval
	if !quiet {
		u.logged = u.clock()
	}
	u.mu.Unlock()
	if !quiet {
		log.Printf("GoHost deploy: refused an unlock from %s: %v", from, err)
	}
}
