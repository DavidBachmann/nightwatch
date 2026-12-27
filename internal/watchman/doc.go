// Package watchman wires Watchman together: the HTTP intake server, the
// window evaluation loop and the delivery loop.
//
// Intake, evaluation and delivery run in separate goroutines and do bounded
// work per tick, so a slow or failing notifier never blocks intake. The
// package defines the interfaces it depends on (Clock, Store, Notifier). It
// must never call a model, and it must never log tokens or event payloads.
package watchman
