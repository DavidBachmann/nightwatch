// Package feed collects live observations from a paired app's log stream.
//
// A collector subscribes to Fly's log stream for exactly one app over core
// NATS. It decodes each line with the app's saved mapping, bound to the app,
// its environment and the confirmed routes through observe.LineDecoder, and
// stores the observations in batches with cases.Store.RecordObservations.
// The first request counts as verified only after the collector reads the
// stored observation back for the paired app and environment.
//
// The collector records what it can see: when the server last confirmed the
// subscription, the last message, the last valid observation, and every gap
// in which lines may have been lost. Core NATS keeps no history. A
// disconnect, a stopped collector, a full queue or a failed write opens a
// gap, and the gap stays visible after the feed recovers. The collector
// never blocks the stream on the store, and no application request waits
// for it. It never pages.
//
// The package must never log or return the stream password, a line, or a
// value from a line. Its logs and errors carry fixed codes.
package feed
