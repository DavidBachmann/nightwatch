// Package cases owns Watchman's durable records in SQLite: events, windows,
// incidents, jobs, the delivery outbox and the audit log.
//
// Every change that must happen together happens in one transaction. When a
// rule fires, the incident, its job and its delivery commit together or not at
// all. The package takes the current time as a parameter and never reads the
// clock. It must never send anything over the network or hold a transaction
// open while another component does I/O.
package cases
