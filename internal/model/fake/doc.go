// Package fake provides a scripted model.Provider for tests.
//
// It replays a queue of responses and errors and records a copy of every
// request it receives, so a test can assert exactly what would have reached a
// model. It never performs I/O.
package fake
