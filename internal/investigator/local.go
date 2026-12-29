package investigator

import (
	"context"
	"errors"
	"log/slog"
	"net"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/model"
)

// Local replaces the Sprite parts of Run for a run on one machine, such as
// nightwatch simulate.
type Local struct {
	// Listener receives the jobs. RunLocal closes it.
	Listener net.Listener
	// Provider answers every model call. It replaces the connector lookup,
	// so cfg.Model names the models and their prices but no connector.
	Provider model.Provider
	// NoModelRetry makes the first failure of a model call final. A
	// stand-in provider that never recovers sets it, so that its failures
	// cost no retry waits.
	NoModelRetry bool
}

// RunLocal serves the investigator like Run, but on l.Listener and with
// l.Provider as its model.
func RunLocal(ctx context.Context, cfg Config, logger *slog.Logger, l Local) error {
	if l.Listener == nil {
		return errors.New("investigator: RunLocal needs a listener")
	}
	defer l.Listener.Close()
	if l.Provider == nil {
		return errors.New("investigator: RunLocal needs a model provider")
	}
	return run(ctx, cfg, deps{clock: clock.System{}, log: logger, provider: l.Provider, listener: l.Listener,
		noModelRetry: l.NoModelRetry})
}
