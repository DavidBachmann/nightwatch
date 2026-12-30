package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/DavidBachmann/nightwatch/internal/replay"
)

const publishUsage = `usage: nightwatch demo publish -capture DIR -out DIR -app-name NAME -vendor-name NAME

publish converts a private capture from nightwatch demo capture into
public frames for a read-only replay. It reads only the files that the
capture's manifest.json lists, and checks each against its hash.

It converts every frame of the live view and of the case page, and every
case view, into public types. A public type holds only counts, times,
states from fixed sets, case IDs, evidence IDs, fixed labels and the two
display names below. Every sentence comes from a fixed template. No
operator name, delivery destination, error text, model text, model ID,
Sprite name, evidence data or name from Watchman's config is copied. A
value that publish cannot prove safe stops the whole run, and the error
names the file and the field. Answers other than 200 and the saved HTML
pages are left out.

The output directory must be new or empty. publish writes it only when
every file converts: the public frames, the public case views, index.json
and public-manifest.json. It writes no HTML.

The output is meant for a public site, but review every file before you
publish it.

flags:
`

func runDemoPublish(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo publish", stderr)
	captureDir := fs.String("capture", "", "the directory of a capture from nightwatch demo capture (required)")
	out := fs.String("out", "", "new or empty directory for the public replay (required)")
	app := fs.String("app-name", "", "display name of the application whose key the live view follows, such as \"Booking API\" (required)")
	vendor := fs.String("vendor-name", "", "display name of the vendor who holds the key, such as \"Acme Analytics\" (required)")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), publishUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("demo publish: unexpected argument %q", fs.Arg(0))
	}
	if *captureDir == "" || *out == "" || *app == "" || *vendor == "" {
		fs.Usage()
		return errors.New("demo publish: -capture, -out, -app-name and -vendor-name are required")
	}
	pm, idx, err := replay.Publish(*captureDir, *out, replay.Names{App: *app, Vendor: *vendor})
	if err != nil {
		return fmt.Errorf("demo publish: %w", err)
	}
	live, cases := 0, 0
	for _, f := range idx.Frames {
		if f.Surface == replay.SurfaceLive {
			live++
		} else {
			cases++
		}
	}
	fmt.Fprintf(stdout, "Published %s: %s, %s and %s in %s, with %s left out. Review every file before you publish it.\n",
		idx.CaseID, plural(live, "live frame", "live frames"), plural(cases, "case frame", "case frames"),
		plural(len(idx.Views), "case view", "case views"), *out, plural(pm.Skipped, "answer other than 200", "answers other than 200"))
	return nil
}
