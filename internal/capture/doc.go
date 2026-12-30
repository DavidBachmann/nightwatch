// Package capture saves what the detector's operator pages show during one
// case, for a later replay. nightwatch demo capture uses it on the
// operator's computer.
//
// A capture polls /live.json and /cases/{id}/live.json. It saves an answer
// as a frame only when the answer differs from the last saved answer of
// its path. The detector's own time of the view (updated_at and updated_text)
// does not count as a difference. Each frame keeps the capture's time and
// the detector's updated_at. The capture saves the HTML of the live view and
// the case page at the start, at each change of the case state or the
// page state, and at the end. Each time that it saves the case page, it
// saves the case view of the operator API, GET /v1/incidents/{id}, too. It
// saves the overview, the case list, the protection page, its JSON and
// the coverage page at the start and at the end. A manifest.json names
// every saved file in order. ReadManifest reads it back.
//
// The capture sends only GET requests. It follows no redirect, uses no
// proxy, and sends plain http only to a loopback address. It sends the
// operator token only as the HTTP Basic password of a page and as the
// bearer token of the case view. It never writes the token into a file, a
// log line or an error. It refuses to save an answer that holds the
// token, and to write a manifest that holds it.
//
// No text of an answer reaches a log line or the manifest. A failed
// request shows as a fixed category, such as a malformed response. A case
// state or a page state counts only when the detector's fixed sets hold it.
//
// A capture holds private case data. It must never be published as it is.
package capture
