// Package site holds the public replay site: its manifest, its archive,
// its server and the check of its public copy.
//
// A site is a directory of static files with a manifest, site.json, at its
// root. The manifest lists every served path with its file in the
// directory, its type, its size and its SHA-256. WriteManifest writes it.
//
// Load reads the manifest and every file that it lists into memory through
// internal/offline, and checks each size and hash. Any problem refuses the
// whole site: a mismatch, a missing file, a symlink or a file outside the
// directory. A duplicate path, an unknown type and a site over its size
// bound also refuse it. After Load, nothing in this package reads the
// filesystem again.
//
// Pack runs Load's checks and writes a tar archive of site.json and the
// files that it lists. It refuses a directory that holds anything else.
//
// The server answers GET and HEAD for the exact paths of the manifest, and
// 404 for every other path. It never decodes, cleans or redirects a path.
// Every answer carries the same security headers, also 400, 404, 405 and
// 503. It refuses a request with a body, keeps a bounded number of
// connections open, and counts every answer in its bandwidth cap. It logs
// one line for each request with the method, the path without the query,
// the status and the duration, within a budget of lines per second. It
// never logs a header or a client address.
//
// Verify fetches every path of a manifest from the public URL, as itself
// and as a browser. It compares each body with the manifest, and each
// header with what the server sends. It refuses headers that change what a
// browser does. It also checks that private routes and path tricks answer
// 404. It bounds what it reads and the problems that it keeps.
//
// Treat the public Sprite as hostile. This package holds no secret and
// reads no environment variable. Only Verify makes outbound requests, on
// the owner's computer.
package site
