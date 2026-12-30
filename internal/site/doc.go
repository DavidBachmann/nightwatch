// Package site holds the public replay site: its manifest, its server and
// the check of its public copy.
//
// A site is a directory of static files with a manifest, site.json, at its
// root. The manifest lists every served path with its file in the
// directory, its type, its size and its SHA-256. WriteManifest writes it.
//
// Load reads the manifest and every file that it lists into memory, and
// checks each size and hash. Any problem refuses the whole site: a
// mismatch, a missing file, a symlink or a file outside the directory. A
// duplicate path, an unknown type and a site over its size bound also
// refuse it. After Load, nothing in this package reads the filesystem
// again.
//
// The server answers GET and HEAD for the exact paths of the manifest, and
// 404 for every other path. It never decodes, cleans or redirects a path.
// Every answer carries the same security headers, also 404, 405 and 503.
// It logs one line for each request with the method, the path without the
// query, the status and the duration. It never logs a header or a client
// address.
//
// Verify fetches every path of a manifest from the public URL. It compares
// each body with the manifest, and each header with what the server sends.
// It also checks that private routes and path tricks answer 404.
//
// Treat the public Sprite as hostile. This package holds no secret and
// reads no environment variable. Only Verify makes outbound requests, on
// the owner's computer.
package site
