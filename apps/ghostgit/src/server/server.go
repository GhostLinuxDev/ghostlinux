// Package server is ghostgit's HTTP server.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

type Server struct {
	http     *http.Server
	listener net.Listener
}

// requestTimeout is the longest one request may take, body and response. A
// push or a clone of a large repository is one long request. It is the most
// request_timeout in ghost.json may ask the node's proxy for, so that the
// proxy's limit, which ghost.json sets, is the one that applies.
const requestTimeout = 3 * time.Hour

// Setup reads the tokens, checks the git helper and the volume, and listens
// for requests.
func Setup() (*Server, error) {
	// Log lines go to stdout as JSON.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		return nil, errors.New("ghostgit must run without root privileges")
	}
	err := loadAccounts()
	if err != nil {
		return nil, err
	}
	err = prepareStorage()
	if err != nil {
		slog.Error("the volume can't hold repositories", "error", err.Error())
	}
	setStorage(err)

	// The app starts without the helper, and fails its health check, so that
	// a deploy to a node without it is refused with the reason.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	version, err := gitVersion(ctx, gitPath)
	if err != nil {
		slog.Error("the git helper does not run", "path", gitPath, "error", err.Error())
	} else {
		slog.Info("found the git helper", "path", gitPath, "version", version)
	}
	setGit(version, err)

	listener, err := appListener()
	if err != nil {
		return nil, err
	}
	server := &http.Server{
		Handler:           routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       requestTimeout,
		WriteTimeout:      requestTimeout,
		IdleTimeout:       90 * time.Second,
	}
	return &Server{http: server, listener: listener}, nil
}

// appListener listens on the loopback port in PORT, which GoHost sets and
// forwards requests to.
func appListener() (net.Listener, error) {
	port := os.Getenv("PORT")
	if port == "" {
		return nil, errors.New("PORT is not set: ghostgit runs on a GoHost node")
	}
	return net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
}

// Run serves requests until GoHost stops the app, then lets those under way
// finish.
func Run(srv *Server) error {
	stop, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer cancel()

	done := make(chan error, 1)
	fmt.Printf("ghostgit listening on %s\n", srv.listener.Addr())
	go func() { done <- srv.http.Serve(srv.listener) }()
	select {
	case err := <-done:
		return err
	case <-stop.Done():
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		slog.Info("draining HTTP requests")
		return srv.http.Shutdown(ctx)
	}
}
