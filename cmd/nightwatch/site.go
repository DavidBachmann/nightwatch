package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
	"github.com/DavidBachmann/nightwatch/internal/site"
)

const serveUsage = `usage: nightwatch demo serve -site DIR [-listen ADDR]

serve is the HTTP service of the public replay Sprite. At start it reads
DIR/site.json and every file that it lists into memory, and checks each
SHA-256. It refuses to start on any problem. After that it never reads
the disk again.

It answers GET and HEAD for the exact paths of site.json and /healthz,
and 404 for every other path. It refuses a request with a body. It keeps
at most 256 connections open, 64 requests in progress and 8 MiB/s of
answers. It reads no secret and no environment variable. Each request
gets one log line on standard output, at most 50 lines a second, with no
header and no client address.

flags:
`

const packUsage = `usage: nightwatch demo pack -site DIR -out FILE.tar

pack builds the archive to upload to the public replay Sprite. It runs
the checks of nightwatch demo serve on DIR first: regular files only, no
symlink, and each size and SHA-256 as site.json says. It refuses a site
directory that holds anything else, such as an unlisted file or an empty
directory. The archive holds site.json and the files that it lists, with
the bytes that the checks read.

FILE must not exist. pack prints the release name, the first 12 hex
digits of the SHA-256 of site.json. Extract each release into a new
directory of that name on the Sprite.

flags:
`

const verifySiteUsage = `usage: nightwatch demo verify-site -site DIR -url https://NAME.sprites.app

verify-site checks from outside that the public replay is the site in DIR.
It fetches every path of DIR/site.json from the URL, as itself and as a
common browser. It compares each body, plain and gzip, with its SHA-256.
It checks the status, the type, the caching headers and the security
headers, and that no header sets a cookie, navigates or opens the site
to other origins. An informational 1xx answer, such as 103 Early Hints,
is a difference too. It checks that private routes such as /v1/incidents
and /sign-in answer 404 with the server's type, cache policy and body.
Only a malformed path may get a proxy's 400, and that 400 must set no
such header either.

It sends only GET requests, uses https only and follows no redirect. It
prints one line for each difference and exits with an error when there is
any. A line names headers and kinds of failure, never a header value, a
cookie or a redirect destination. It stops after 500 differences. It
holds no secret, so it is safe to run from a laptop or a schedule.

flags:
`

const checkSpriteUsage = `usage: nightwatch demo check-sprite -sprite NAME -org ORG

check-sprite checks from this computer that the public replay Sprite
stands alone. It reads the Sprites API with SPRITES_TOKEN, a token of the
organization ORG, and runs nothing inside the Sprite. It checks that:

  - the Sprite belongs to ORG, carries no label and has a spend limit
  - it runs only its http service, with no environment variable, and no
    other service has a public URL
  - no connector admits it, the Fly private network connector neither
  - no service grant names it, and the platform lists nothing that it
    may call
  - its egress policy denies every domain and allows nothing

Each condition needs explicit evidence. A list that may have more pages,
a policy that the check cannot read, a missing field or an API that does
not answer leaves the condition unverified, and its check fails.

It warns when ORG holds other Sprites. It only reads. Run it before the
URL goes public, and again after every change to the organization's
connectors, grants or policies.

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

func runDemoPack(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo pack", stderr)
	dir := fs.String("site", "", "site directory with site.json, as nightwatch demo render wrote it (required)")
	out := fs.String("out", "", "new archive file, such as site.tar (required)")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), packUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("demo pack: unexpected argument %q", fs.Arg(0))
	}
	if *dir == "" || *out == "" {
		fs.Usage()
		return errors.New("demo pack: -site and -out are required")
	}
	p, err := site.PackFile(*dir, *out)
	if err != nil {
		return fmt.Errorf("demo pack: %w", err)
	}
	fmt.Fprintf(stdout, "Packed %s of %s into %s, %d bytes. Release %s.\n",
		plural(p.Files, "file", "files"), *dir, *out, p.Bytes, p.Release)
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
	case errors.Is(err, site.ErrProblemLimit):
		return fmt.Errorf("demo verify-site: the check stopped after %s, its bound; the public site is not the one in %s",
			plural(len(r.Problems), "difference", "differences"), *dir)
	case err != nil:
		return fmt.Errorf("demo verify-site: %w", err)
	case len(r.Problems) > 0:
		return fmt.Errorf("demo verify-site: %s; the public site is not the one in %s", plural(len(r.Problems), "difference", "differences"), *dir)
	}
	fmt.Fprintf(stdout, "%s matches %s: %s, and %s answer 404.\n",
		*publicURL, *dir, plural(r.Paths, "path", "paths"), plural(r.Probes, "probe path", "probe paths"))
	return nil
}

func runDemoCheckSprite(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo check-sprite", stderr)
	sprite := fs.String("sprite", "", "name of the public replay Sprite (required)")
	org := fs.String("org", "", "Fly organization that holds it, which SPRITES_TOKEN belongs to (required)")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), checkSpriteUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("demo check-sprite: unexpected argument %q", fs.Arg(0))
	}
	if *sprite == "" || *org == "" {
		fs.Usage()
		return errors.New("demo check-sprite: -sprite and -org are required")
	}
	ctx, stop := signalContext()
	defer stop()
	report := doctor.CheckPublicSprite(ctx, doctor.PublicSpriteOptions{Sprite: *sprite, Org: *org}, doctor.SystemDeps())
	write := report.WriteText
	if *asJSON {
		write = report.WriteJSON
	}
	if err := write(stdout); err != nil {
		return fmt.Errorf("demo check-sprite: write report: %w", err)
	}
	if report.Failed() {
		return fmt.Errorf("demo check-sprite: %d of %d checks failed; keep the URL private", report.Count(doctor.Fail), len(report.Checks))
	}
	return nil
}
