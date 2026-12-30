package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/site"
)

const serveUsage = `usage: nightwatch demo serve -site DIR [-listen ADDR]

serve is the HTTP service of the public replay Sprite. At start it reads
DIR/site.json and every file that it lists into memory, and checks each
SHA-256. It refuses to start on any problem. After that it never reads
the disk again.

It answers GET and HEAD for the exact paths of site.json and /healthz,
and 404 for every other path. It reads no secret and no environment
variable. Each request gets one log line on standard output, with no
header and no client address.

flags:
`

const verifySiteUsage = `usage: nightwatch demo verify-site -site DIR -url https://NAME.sprites.app

verify-site checks from outside that the public replay is the site in DIR.
It fetches every path of DIR/site.json from the URL. It compares each
body, plain and gzip, with its SHA-256. It checks the status, the type,
the caching headers and the security headers. It checks that private
routes such as /v1/incidents and /sign-in, and path tricks, answer 404.

It sends only GET requests, uses https only and follows no redirect. It
prints one line for each difference and exits with an error when there is
any. It holds no secret, so it is safe to run from a laptop or a schedule.

flags:
`

func runDemoServe(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo serve", stderr)
	dir := fs.String("site", "", "site directory with site.json (required)")
	listen := fs.String("listen", ":8080", "address to listen on")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), serveUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("demo serve: unexpected argument %q", fs.Arg(0))
	}
	if *dir == "" {
		fs.Usage()
		return errors.New("demo serve: -site is required")
	}
	s, err := site.Load(*dir)
	if err != nil {
		return fmt.Errorf("demo serve: %w", err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("demo serve: %w", err)
	}
	log := slog.New(slog.NewJSONHandler(stdout, nil))
	log.Info("site listening", "addr", ln.Addr().String(), "paths", s.Len(), "bytes", s.Bytes())
	ctx, stop := signalContext()
	defer stop()
	if err := site.Serve(ctx, ln, s, site.Options{Log: log}); err != nil {
		return fmt.Errorf("demo serve: %w", err)
	}
	return nil
}

func runDemoVerifySite(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo verify-site", stderr)
	dir := fs.String("site", "", "site directory with site.json, as built (required)")
	publicURL := fs.String("url", "", "public origin of the replay, such as https://NAME.sprites.app (required)")
	timeout := fs.Duration("timeout", 5*time.Minute, "time limit for the whole check")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), verifySiteUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("demo verify-site: unexpected argument %q", fs.Arg(0))
	}
	if *dir == "" || *publicURL == "" {
		fs.Usage()
		return errors.New("demo verify-site: -site and -url are required")
	}
	s, err := site.Load(*dir)
	if err != nil {
		return fmt.Errorf("demo verify-site: the local site: %w", err)
	}
	ctx, stop := signalContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	r, err := site.Verify(ctx, s, site.VerifyOptions{URL: *publicURL})
	for _, p := range r.Problems {
		fmt.Fprintln(stdout, p)
	}
	switch {
	case err != nil:
		return fmt.Errorf("demo verify-site: %w", err)
	case len(r.Problems) > 0:
		return fmt.Errorf("demo verify-site: %s; the public site is not the one in %s", plural(len(r.Problems), "difference", "differences"), *dir)
	}
	fmt.Fprintf(stdout, "%s matches %s: %s, and %s answer 404.\n",
		*publicURL, *dir, plural(r.Paths, "path", "paths"), plural(r.Probes, "probe path", "probe paths"))
	return nil
}
