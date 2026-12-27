// Package httpserver runs a service's HTTP server: it starts it, logs its
// requests, and stops it without dropping any.
package httpserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// Defaults for what a service leaves unset.
const (
	defaultReadHeaderTimeout = 10 * time.Second
	defaultIdleTimeout       = 2 * time.Minute
	defaultMaxHeaderBytes    = 64 << 10
	// Kubernetes sends SIGTERM and waits terminationGracePeriodSeconds (30 by
	// default) before killing the pod; requests in hand get most of that.
	defaultShutdownTimeout = 20 * time.Second
	healthcheckTimeout     = 2 * time.Second
)

// Options may all be left out.
type Options struct {
	// Logger is told of the start and the stop, and of what net/http has to
	// say; nil is slog.Default().
	Logger *slog.Logger
	// Drain is how long to go on as before once ctx is done. The ingress may
	// still send requests for a few seconds after Kubernetes asked the pod to
	// stop. Together with ShutdownTimeout it must be less than the pod's
	// terminationGracePeriodSeconds.
	Drain time.Duration
	// ShutdownTimeout is how long the requests in hand then get to finish; 0 is
	// 20 seconds.
	ShutdownTimeout time.Duration
	// Listener is used instead of listening on the server's Addr.
	Listener net.Listener
}

// Serve serves until ctx is done, which is typically
//
//	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
//
// and then lets the requests in hand finish. It is nil when they did.
//
// Set the server's ReadTimeout and WriteTimeout to suit the service: they are
// left as they are, and without them a slow client can hold a connection for as
// long as it likes. The other limits get a default when they are not set.
func Serve(ctx context.Context, server *http.Server, options Options) error {
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if options.ShutdownTimeout == 0 {
		options.ShutdownTimeout = defaultShutdownTimeout
	}
	if server.ReadHeaderTimeout == 0 {
		server.ReadHeaderTimeout = defaultReadHeaderTimeout
	}
	if server.IdleTimeout == 0 {
		server.IdleTimeout = defaultIdleTimeout
	}
	if server.MaxHeaderBytes == 0 {
		server.MaxHeaderBytes = defaultMaxHeaderBytes
	}
	if server.ErrorLog == nil {
		server.ErrorLog = slog.NewLogLogger(logger.With("component", "http.server").Handler(), slog.LevelWarn)
	}
	listener := options.Listener
	if listener == nil {
		var err error
		if listener, err = net.Listen("tcp", server.Addr); err != nil {
			return err
		}
	}

	logger.Info("listening", "address", listener.Addr().String())
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(listener) }()
	select {
	case err := <-stopped:
		return err
	case <-ctx.Done():
	}
	logger.Info("shutting down")
	select {
	case err := <-stopped:
		return err
	case <-time.After(options.Drain):
	}
	// Not ctx, which is done already.
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), options.ShutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdown); err != nil {
		// Cuts off what did not finish in time.
		return errors.Join(fmt.Errorf("requests were still running after %s: %w", options.ShutdownTimeout, err), server.Close())
	}
	return nil
}

// Healthcheck is whether url answers with a 2xx status within two seconds. It
// is docker compose's healthcheck, as a command of the service itself, since the
// images have no shell or curl:
//
//	case "healthcheck":
//		err = httpserver.Healthcheck(ctx, "http://127.0.0.1:"+port+"/healthz")
func Healthcheck(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, healthcheckTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return fmt.Errorf("unhealthy: %w", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<16))
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("unhealthy: %s answered %s", url, response.Status)
	}
	return nil
}
