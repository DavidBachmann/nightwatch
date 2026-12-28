package evidence

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

// shutdownTimeout bounds how long Run waits for open requests after ctx ends.
const shutdownTimeout = 10 * time.Second

// Run serves the evidence service on cfg.ListenAddr until ctx ends. Then it
// stops taking requests, waits for open ones, writes the last refusal
// summaries and closes the database.
func Run(ctx context.Context, cfg Config, logger *slog.Logger) error {
	return run(ctx, cfg, logger, nil)
}

// RunListener is Run on a listener that the caller opened, such as the
// loopback listener of nightwatch simulate. It ignores cfg.ListenAddr and
// closes ln.
func RunListener(ctx context.Context, cfg Config, logger *slog.Logger, ln net.Listener) error {
	defer ln.Close()
	return run(ctx, cfg, logger, ln)
}

// run listens on cfg.ListenAddr when ln is nil.
func run(ctx context.Context, cfg Config, logger *slog.Logger, ln net.Listener) error {
	s, err := newService(ctx, cfg, logger, clock.System{})
	if err != nil {
		return err
	}
	defer s.Close()

	stopFlush := make(chan struct{})
	flushDone := make(chan struct{})
	go func() {
		defer close(flushDone)
		s.flushRefusalsUntil(stopFlush, refusalFlushInterval)
	}()
	// Runs after the server has stopped, so no refusal arrives after the
	// last flush.
	defer func() {
		close(stopFlush)
		<-flushDone
		flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
		defer cancel()
		if err := s.flushRefusals(flushCtx); err != nil {
			logger.Error("write refusal summaries", "err", err)
		}
	}()

	if ln == nil {
		if ln, err = net.Listen("tcp", cfg.ListenAddr); err != nil {
			return fmt.Errorf("listen: %w", err)
		}
	}
	srv := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		// WriteTimeout must exceed the longest tool call: toolTimeout, the
		// history wait and writeTimeout.
		WriteTimeout:   toolTimeout + time.Duration(cfg.HistoryWait) + writeTimeout + 15*time.Second,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 64 << 10,
		ErrorLog:       slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	logger.Info("evidence service listening", "addr", ln.Addr().String())

	select {
	case err := <-served:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	logger.Info("evidence service stopped")
	return nil
}
