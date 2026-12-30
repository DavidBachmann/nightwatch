// Package client is the HTTP client for the private evidence service.
//
// The investigator calls Tool with a case grant as its bearer token. The detector
// calls Signal and Evidence with its own token. Every call has its own
// deadline, reads a bounded body and never follows a redirect. The default
// transport ignores HTTP_PROXY and its relatives, so a bearer token goes only
// to the evidence host.
//
// The package owns the wire format of those routes, not their meaning: it
// returns the evidence envelope as the service sent it, and the caller decides
// what reaches a model. It must never log or return a token, and it must never
// send a request to a host other than its base URL.
package client
