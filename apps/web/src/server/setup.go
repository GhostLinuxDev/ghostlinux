// Package server runs the website: the home page, and the update feed.
package server

import (
	"context"
	"fmt"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/pages"
	"github.com/ghostlinuxdev/ghostlinux/apps/web/src/updates"
	"github.com/ghostlinuxdev/ghostlinux/src/lib/config"
)

// Server is the website's HTTP server and the feed it serves.
type Server struct {
	http     *http.Server
	listener net.Listener
	feed     *updates.Feed
}

// Setup prepares the pages and server and verifies the feed's key list
// against the pinned root fingerprint.
func Setup(files fs.FS, keyList []byte, root string) (*Server, error) {
	// Log lines go to stdout as JSON.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		return nil, fmt.Errorf("the website must run without root privileges")
	}
	// make run names the web app's folder in LIVE_FILES, to serve the files
	// in it as they are edited. A node never sets it.
	live := os.Getenv("LIVE_FILES")
	if live != "" {
		files = os.DirFS(live)
	}
	err := pages.Configure(files)
	if err != nil {
		return nil, err
	}
	keyring, err := updates.LoadKeyring(keyList, root)
	if err != nil {
		return nil, err
	}
	upstream := config.Get("RELEASE_UPSTREAM")
	if upstream == "" {
		upstream = updates.DefaultUpstream
	}
	feed := updates.NewFeed(upstream, &http.Client{Timeout: 10 * time.Minute}, keyring)
	updates.Configure(feed)
	listener, err := appListener()
	if err != nil {
		return nil, err
	}
	handler := routes()
	if live != "" {
		handler = pages.Live(files, handler)
	}
	return &Server{http: newHTTPServer(handler), listener: listener, feed: feed}, nil
}

func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
}

// appListener listens on the loopback port in PORT, which GoHost sets and
// forwards requests to. Without PORT it listens on port 8080 of this
// machine, for go run.
func appListener() (net.Listener, error) {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	return net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
}

// Run serves until GoHost sends SIGTERM, and follows the channels meanwhile.
func Run(srv *Server) error {
	stop, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	go srv.feed.Run(stop)
	done := make(chan error, 1)
	slog.Info("web.listening", "address", srv.listener.Addr().String(), "upstream", srv.feed.Upstream)
	go func() { done <- srv.http.Serve(srv.listener) }()
	select {
	case err := <-done:
		return err
	case <-stop.Done():
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		log.Print("web: draining HTTP requests")
		return srv.http.Shutdown(ctx)
	}
}
