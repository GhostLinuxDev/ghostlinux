package server

import (
	"context"
	"fmt"
	"log"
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
	uid      int
	gid      int
}

func Setup() (*Server, error) {
	// Log lines go to stdout as JSON.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	// check for root privileges and get UID/GID
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 || gid == 0 {
		return nil, fmt.Errorf("the GoHost app must run without root privileges")
	}
	// describe the app for logging purposes
	info, err := describeApp()
	if err != nil {
		return nil, fmt.Errorf("describe app: %w", err)
	}

	// store the app info for later use
	homeInfo = info
	// setup a listener for http
	listener, err := appListener()
	if err != nil {
		return nil, err
	}

	return &Server{http: newHTTPServer(), listener: listener, uid: uid, gid: gid}, nil
}

// The canary app's limits on one request. They are long, as
// an app that takes uploads would need, and within GoHost's own for port
// 443, which no app can exceed. Each covers a whole request or response.
const (
	readTimeout  = 2 * time.Minute
	writeTimeout = 5 * time.Minute
)

func newHTTPServer() *http.Server {
	return &http.Server{
		Handler:           routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       90 * time.Second,
	}
}

// appListener listens on the loopback port in PORT, which GoHost sets and
// forwards requests to. Without PORT it listens on port 8080 on every
// interface, for the plain HTTP boot checks.
func appListener() (net.Listener, error) {
	port := os.Getenv("PORT")
	if port == "" {
		return net.Listen("tcp4", ":8080")
	}
	return net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
}

func Run(srv *Server) error {
	stop, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer cancel()

	done := make(chan error, 1)
	if os.Getenv("PORT") != "" {
		fmt.Printf("GoHost app listening on %s (UID %d, GID %d)\n", srv.listener.Addr(), srv.uid, srv.gid)
	} else {
		fmt.Printf("GoHost app listening on port 8080 (UID %d, GID %d)\n", srv.uid, srv.gid)
	}
	go func() { done <- srv.http.Serve(srv.listener) }()
	select {
	case err := <-done:
		return err
	case <-stop.Done():
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		log.Print("GoHost app: draining HTTP requests")
		return srv.http.Shutdown(ctx)
	}
}
