package notifier

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/connector"
)

// Local replaces the Sprite parts of Run for a run on one machine, such as
// nightwatch simulate.
type Local struct {
	// Listener receives the detector's requests. RunLocal closes it.
	Listener net.Listener
	// GatewayBaseURL stands in for the connector gateway of every provider.
	// It must be a plain http URL on a loopback address, so a local run
	// cannot send a message to a real provider.
	GatewayBaseURL string
	// Clock, when set, replaces the system clock, as in a test that signs
	// requests with a fake clock.
	Clock Clock
}

// RunLocal serves the notifier like Run, but on l.Listener and with every
// provider call sent to l.GatewayBaseURL.
func RunLocal(ctx context.Context, cfg Config, logger *slog.Logger, l Local) error {
	if l.Listener == nil {
		return errors.New("notifier: RunLocal needs a listener")
	}
	defer l.Listener.Close()
	if err := checkLoopbackGateway(l.GatewayBaseURL); err != nil {
		return err
	}
	var clk Clock = clock.System{}
	if l.Clock != nil {
		clk = l.Clock
	}
	return run(ctx, cfg, deps{
		resolver:     connector.Static{GatewayBaseURL: l.GatewayBaseURL},
		client:       gatewayClient(),
		clock:        clk,
		checkGateway: checkLoopbackGateway,
		log:          logger,
		listener:     l.Listener,
	})
}

// checkLoopbackGateway accepts only a plain http URL whose host is a
// loopback IP address.
func checkLoopbackGateway(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("notifier: the local gateway must be a plain http URL")
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("notifier: the local gateway %s is not on a loopback address", u.Host)
	}
	return nil
}
