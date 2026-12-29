package deploy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHandlerRemovesAbandonedUploads(t *testing.T) {
	root := t.TempDir()
	abandoned := filepath.Join(root, "releases", stagingPrefix+"123")
	for _, dir := range []string{filepath.Join(root, "releases", "v1"), abandoned} {
		err := os.MkdirAll(dir, 0755)
		if err != nil {
			t.Fatal(err)
		}
		err = os.WriteFile(filepath.Join(dir, "app"), []byte("app"), 0755)
		if err != nil {
			t.Fatal(err)
		}
	}
	err := os.WriteFile(filepath.Join(root, "selection"), []byte("v1\n\n"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: Store{Root: root, App: "demo", Keyring: testKeyring(t)}}
	s.Handler()
	_, err = os.Stat(abandoned)
	if !os.IsNotExist(err) {
		t.Fatalf("abandoned upload remains: %v", err)
	}
	err = s.checkReleaseLayout("v1")
	if err != nil {
		t.Fatalf("cleanup damaged a release: %v", err)
	}
}

// pipeListener serves one in-memory connection, so no port is needed.
type pipeListener struct {
	conns chan net.Conn
}

func (l pipeListener) Accept() (net.Conn, error) {
	conn, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return conn, nil
}

func (l pipeListener) Close() error {
	close(l.conns)
	return nil
}

func (l pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

// An upload has its own deadline, longer than the server's timeouts.
func TestUploadDeadline(t *testing.T) {
	original := uploadTimeout
	defer func() { uploadTimeout = original }()

	const body = "--x\r\nContent-Disposition: form-data; name=\"app\"\r\n\r\napp\r\n--x--\r\n"
	// Stall inside the file data, where a slow upload spends its time.
	split := strings.Index(body, "\r\n\r\n") + len("\r\n\r\na")
	for _, test := range []struct {
		name   string
		limit  time.Duration
		finish bool
		want   int
	}{
		// The slow body is read in full, then fails as an incomplete release.
		{"slower than the server timeouts", 5 * time.Second, true, http.StatusBadRequest},
		{"slower than the upload limit", 100 * time.Millisecond, false, http.StatusRequestTimeout},
	} {
		t.Run(test.name, func(t *testing.T) {
			uploadTimeout = test.limit
			mux := http.NewServeMux()
			mux.HandleFunc("PUT /v1/releases/{sha256}", (&Store{Root: t.TempDir(), App: "demo", Keyring: testKeyring(t)}).upload)
			server := &http.Server{Handler: mux, ReadTimeout: 50 * time.Millisecond, WriteTimeout: 50 * time.Millisecond}
			listener := pipeListener{conns: make(chan net.Conn, 1)}
			client, conn := net.Pipe()
			listener.conns <- conn
			go server.Serve(listener)
			defer server.Close()
			defer client.Close()
			err := client.SetDeadline(time.Now().Add(3 * time.Second))
			if err != nil {
				t.Fatal(err)
			}

			go func() {
				fmt.Fprintf(client, "PUT /v1/releases/%s HTTP/1.1\r\nHost: ghost\r\n"+
					"Content-Type: multipart/form-data; boundary=x\r\nContent-Length: %d\r\n\r\n",
					strings.Repeat("a", 64), len(body))
				io.WriteString(client, body[:split])
				if test.finish {
					time.Sleep(200 * time.Millisecond)
					io.WriteString(client, body[split:])
				}
			}()
			response, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != test.want {
				data, _ := io.ReadAll(response.Body)
				t.Fatalf("got status %d, want %d: %s", response.StatusCode, test.want, data)
			}
		})
	}
}
