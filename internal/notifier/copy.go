package notifier

import (
	"context"
	"errors"
	"strings"
)

// checkCopyTo checks the route of the copies: another configured route than
// the primary one.
func checkCopyTo(add func(string, ...any), c Config) {
	_, configured := newSenders(c, nil)[c.CopyTo]
	switch {
	case c.CopyTo == "":
	case c.CopyTo == c.Primary:
		add("copy_to must name another route than primary")
	case !configured:
		add("copy_to %q is not configured: use slack, resend or the name of a channel that this config has", c.CopyTo)
	}
}

// copyPage sends p through the copy_to route, after the primary route took
// it. It works in the background, so the detector has its answer already.
// A copy gets one attempt. A failure, or a stop of the service before it is
// out, loses the copy and never the page.
func (s *service) copyPage(p page, key string, attrs []any) {
	to := s.cfg.CopyTo
	if to == "" {
		return
	}
	s.copies.Go(func() {
		// One copy at a time keeps the alert before its update, and the
		// update then finds the thread.
		s.copying.Lock()
		defer s.copying.Unlock()
		attrs := append(attrs, routeAttrs(to)...)
		if err := s.sendCopy(to, p, key); err != nil {
			code := "connector_not_connected"
			var pe *providerError
			if errors.As(err, &pe) {
				code = pe.code
				if refusedByGateway(pe.status) {
					s.markStale(to, pe.status)
				}
			}
			s.log.Warn("copy of the page failed, and nothing repeats it; the page itself is out", append(attrs, "error_code", code)...)
			return
		}
		s.log.Info("copy of the page accepted by provider", attrs...)
	})
}

// sendCopy sends one copy. The reference of a case's first copy is kept with
// the receipts, so Slack shows the later ones as replies to it.
func (s *service) sendCopy(to string, p page, key string) error {
	ctx := context.Background()
	base, err := s.gatewayBase(ctx, to)
	if err != nil {
		return err
	}
	thread := threadKey(installationOf(key, p.CaseID), p.CaseID, to)
	first, found, _ := s.idempotency.begin(thread)
	// The version names the channel. A thread of another channel has no
	// place in this one.
	if found && first.RecipientVersion == s.versions[to] {
		p.Thread = first.ProviderRef
	}
	ref, err := s.senders[to].sendPage(ctx, base, p, key+"/copy")
	if p.Thread != "" {
		return err
	}
	var receipt *acceptedResponse
	if err == nil {
		receipt = &acceptedResponse{Status: "accepted", Provider: providerOf(to), ProviderRef: ref, Route: to, RecipientVersion: s.versions[to]}
	}
	if storeErr := s.idempotency.finish(thread, receipt); storeErr != nil {
		s.log.Error("receipt file did not take the thread of a case", "case_id", p.CaseID, "err", storeErr)
	}
	return err
}

// threadKey is the key of a case's first message on a route among the
// receipts. It names the installation, because a new database counts its
// cases from the start again.
func threadKey(installation, caseID, to string) string {
	return installation + "/" + caseID + "/copy/" + to
}

// installationOf returns the installation in the delivery key of a case.
func installationOf(key, caseID string) string {
	installation, _, _ := strings.Cut(key, "/"+caseID+"/")
	return installation
}

// waitCopies waits for the copies that still run, until ctx is done.
func (s *service) waitCopies(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		s.copies.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
