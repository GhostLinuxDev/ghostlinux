package proxy

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/contact"
)

// The longest the proxy waits for GoHost. A certificate GoHost already
// has comes back at once, and one from Let's Encrypt takes longer than a
// handshake may anyway.
const (
	certificateTimeout = 30 * time.Second
	signTimeout        = 5 * time.Second
)

// client asks GoHost for certificates and signatures, so the proxy serves
// TLS without holding a private key.
type client struct {
	pipe *contact.Pipe

	mu      sync.Mutex
	next    uint64
	waiting map[uint64]chan contact.Message
	closed  bool
}

func newClient(p *contact.Pipe) *client {
	return &client{pipe: p, waiting: map[uint64]chan contact.Message{}}
}

// call sends request and waits for GoHost's answer.
func (c *client) call(ctx context.Context, request contact.Message) (contact.Message, error) {
	answer := make(chan contact.Message, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return contact.Message{}, contact.ErrClosed
	}
	c.next++
	request.ID = c.next
	c.waiting[request.ID] = answer
	c.mu.Unlock()

	err := c.pipe.Send(request)
	if err != nil {
		c.forget(request.ID)
		return contact.Message{}, err
	}
	select {
	case reply := <-answer:
		if reply.Error != "" {
			return contact.Message{}, errors.New(reply.Error)
		}
		return reply, nil
	case <-ctx.Done():
		c.forget(request.ID)
		return contact.Message{}, ctx.Err()
	}
}

func (c *client) forget(id uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.waiting, id)
}

// answer passes GoHost's answer to the call waiting for it, if one still is.
func (c *client) answer(reply contact.Message) {
	c.mu.Lock()
	waiting := c.waiting[reply.ID]
	delete(c.waiting, reply.ID)
	c.mu.Unlock()
	if waiting != nil {
		waiting <- reply
	}
}

// close fails every call, waiting or to come, once GoHost has gone.
func (c *client) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for id, waiting := range c.waiting {
		waiting <- contact.Message{ID: id, Error: contact.ErrClosed.Error()}
		delete(c.waiting, id)
	}
}

// GetCertificate returns the certificate GoHost chose for hello, whose
// private key stays with GoHost.
func (c *client) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	ctx := hello.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, certificateTimeout)
	defer cancel()
	reply, err := c.call(ctx, contact.Message{Op: contact.OpGetCertificate, Hello: contact.HelloOf(hello)})
	if err != nil {
		return nil, err
	}
	if len(reply.Chain) == 0 {
		return nil, errors.New("GoHost sent no certificate")
	}
	leaf, err := x509.ParseCertificate(reply.Chain[0])
	if err != nil {
		return nil, err
	}
	key := &remoteKey{client: c, id: reply.Key, public: leaf.PublicKey}
	return &tls.Certificate{Certificate: reply.Chain, Leaf: leaf, PrivateKey: key}, nil
}

// remoteKey is a private key GoHost holds, which signs by asking GoHost.
type remoteKey struct {
	client *client
	id     string
	public crypto.PublicKey
}

func (k *remoteKey) Public() crypto.PublicKey {
	return k.public
}

// Sign asks GoHost to sign digest. GoHost uses its own source of randomness.
func (k *remoteKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	request := contact.Message{Op: contact.OpSign, Key: k.id, Digest: digest, Hash: opts.HashFunc()}
	pss, ok := opts.(*rsa.PSSOptions)
	if ok {
		request.PSS, request.SaltLength = true, pss.SaltLength
	}
	ctx, cancel := context.WithTimeout(context.Background(), signTimeout)
	defer cancel()
	reply, err := k.client.call(ctx, request)
	if err != nil {
		return nil, err
	}
	return reply.Signature, nil
}
