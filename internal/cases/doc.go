// Package cases owns the detector's durable records in SQLite: events, windows,
// observations and their history imports, watches and their evidence,
// baseline cursors, incidents, jobs, the delivery outbox, the state of each
// case's archive copy and the audit log.
//
// Every change that must happen together happens in one transaction. When a
// rule fires, the incident, its job and its delivery commit together or not at
// all. A watch evaluation records its matches, their case, any page and the
// cursor of the observations it read in one transaction. A baseline window
// records its cases, their members, the job and first page of each new
// case, its notice and the move of the feed's cursor in one transaction.
// The evidence monitor records each watch's evidence state, its cursor and
// any notice in one transaction. The package takes the current time as a
// parameter and never reads the clock. It must never
// send anything over the network or hold a transaction open while another
// component does I/O.
package cases
