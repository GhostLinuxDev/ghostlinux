package main

// ghost always sends a whole release, so these checks talk to the deploy API
// directly to stop an upload halfway.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/src/lib/deploykey"
)

const (
	uploadWait = 10 * time.Second
)

// dropUpload starts uploading the built release, ends the upload halfway and
// checks that the host rejects it.
func (c *checker) dropUpload(id string) error {
	conn, replies, err := c.startUpload(id)
	if err != nil {
		return err
	}
	defer conn.Close()
	return cutUpload(conn, replies)
}

// startUpload sends half of the built release. It returns the open connection
// and the reader for the host's replies.
func (c *checker) startUpload(id string) (*tls.Conn, *bufio.Reader, error) {
	config, err := deployTLS(filepath.Join(c.secrets, "deploy"))
	if err != nil {
		return nil, nil, err
	}
	body, contentType, err := releaseBody(filepath.Join(c.appDir, "bin"))
	if err != nil {
		return nil, nil, err
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(c.deployPort))
	ctx, cancel := context.WithTimeout(c.ctx, uploadWait)
	defer cancel()
	dialer := &tls.Dialer{Config: config}
	dialed, err := dialer.DialContext(ctx, "tcp4", address)
	if err != nil {
		return nil, nil, fmt.Errorf("connect to the deploy API: %w", err)
	}
	conn := dialed.(*tls.Conn)
	replies, err := sendHalf(conn, address, id, contentType, body)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	fmt.Fprintf(c.log, "Sent %d of %d bytes of release %s\n", len(body)/2, len(body), id)
	return conn, replies, nil
}

// sendHalf asks to upload a release and, once the host starts reading it,
// sends the first half.
func sendHalf(conn net.Conn, address, id, contentType string, body []byte) (*bufio.Reader, error) {
	err := conn.SetDeadline(time.Now().Add(uploadWait))
	if err != nil {
		return nil, err
	}
	_, err = fmt.Fprintf(conn, "PUT /v1/releases/%s HTTP/1.1\r\nHost: %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n",
		id, address, contentType, len(body))
	if err != nil {
		return nil, fmt.Errorf("start the upload: %w", err)
	}
	replies := bufio.NewReader(conn)
	reply, err := http.ReadResponse(replies, nil)
	if err != nil {
		return nil, fmt.Errorf("wait for the host to read the upload: %w", err)
	}
	if reply.StatusCode != http.StatusContinue {
		return nil, fmt.Errorf("host answered the upload with %s, want 100 Continue", reply.Status)
	}
	_, err = conn.Write(body[:len(body)/2])
	if err != nil {
		return nil, fmt.Errorf("send half of the upload: %w", err)
	}
	return replies, nil
}

// cutUpload closes the sending side of a partial upload and checks the host's
// reply.
func cutUpload(conn *tls.Conn, replies *bufio.Reader) error {
	err := conn.CloseWrite()
	if err != nil {
		return fmt.Errorf("end the upload: %w", err)
	}
	reply, err := http.ReadResponse(replies, nil)
	if err != nil {
		return fmt.Errorf("read the reply to a cut upload: %w", err)
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusBadRequest {
		return fmt.Errorf("host answered a cut upload with %s, want 400", reply.Status)
	}
	_, err = io.Copy(io.Discard, reply.Body)
	return err
}

// releaseBody encodes the signed release in dir as ghost uploads it.
func releaseBody(dir string) ([]byte, string, error) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, file := range []struct{ field, name string }{
		{"app", "app"}, {"manifest", "manifest.json"}, {"signature", "manifest.sig"},
	} {
		data, err := os.ReadFile(filepath.Join(dir, file.name))
		if err != nil {
			return nil, "", fmt.Errorf("read the built release: %w", err)
		}
		part, err := writer.CreateFormFile(file.field, file.name)
		if err != nil {
			return nil, "", err
		}
		_, err = part.Write(data)
		if err != nil {
			return nil, "", err
		}
	}
	err := writer.Close()
	if err != nil {
		return nil, "", err
	}
	return body.Bytes(), writer.FormDataContentType(), nil
}

// deployTLS identifies the check with the deploy key in dir.
func deployTLS(dir string) (*tls.Config, error) {
	seed, err := os.ReadFile(filepath.Join(dir, "key"))
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("the check needs a deploy key with no passphrase; run ghost passphrase --remove")
	}
	identity, err := deploykey.ClientCertificate(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Join(dir, "host-ca.pem"))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("host-ca.pem contains no valid CA certificates")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{identity}}, nil
}
