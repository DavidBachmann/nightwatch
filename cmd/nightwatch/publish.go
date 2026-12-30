package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/DavidBachmann/nightwatch/internal/offline"
	"github.com/DavidBachmann/nightwatch/internal/replay"
)

const publishUsage = `usage: nightwatch demo publish -capture DIR -out DIR -app-name NAME -vendor-name NAME [-routes FILE] [-allow-incomplete]

publish converts a private capture from nightwatch demo capture into
public frames for a read-only replay. It reads only the files that the
capture's manifest.json lists, as regular files inside the capture, and
checks each against its hash.

It converts every frame of the live view and of the case page, and every
case view, into public types. A public type holds only counts, times,
states from fixed sets, case IDs, evidence IDs, fixed labels and the two
display names below. Every sentence comes from a fixed template. No
operator name, delivery destination, error text, model text, model ID,
Sprite name, evidence data or name from Watchman's config is copied. A
value that publish cannot prove safe stops the whole run, and the error
names the file and the field. Answers other than 200 and the saved HTML
pages are left out. publish replays only two kinds of case: a request
surge of the followed key, and a surge of failed sign-ins.

Every frame must show the captured case, or no case. A frame of the live
view that shows an earlier case, from before the captured case appeared,
keeps its window and its feed, and loses that case. A live view that
shows another case after the captured case appeared stops the run.

The capture must have stopped because the case reached a final state,
and its last case frame and its last case view must show that state.
With -allow-incomplete, publish also converts a capture that stopped
earlier, and the replay says on every page that it is incomplete.

A session or an account of a sign-in case shows only by a replay-local
name, such as "Session 3" and "Account 1", which counts up in the order
of the session list. Watchman's references never reach a file. An
operation such as GET /v1/records is public only when the -routes file
lists it, one per line. Every other operation shows as "another
operation", or as the app's display name where a page names the
followed operation.

The output directory must be new or empty. publish writes it only when
every file converts and the result passes the check of nightwatch demo
render: the public frames, the public case views, index.json and
public-manifest.json. It writes no HTML: nightwatch demo render does.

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
	routesFile := fs.String("routes", "", "file of the operations that the frames may name, one per line, such as GET /v1/records")
	incomplete := fs.Bool("allow-incomplete", false, "publish a capture that stopped before the case reached a final state, labelled incomplete")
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
	routes, err := readRoutes(*routesFile)
	if err != nil {
		return fmt.Errorf("demo publish: %w", err)
	}
	pm, idx, err := replay.Publish(*captureDir, *out, replay.Names{App: *app, Vendor: *vendor}, routes,
		replay.PublishOptions{AllowIncomplete: *incomplete})
	if errors.Is(err, replay.ErrIncomplete) {
		return fmt.Errorf("demo publish: %w; capture the case to its end, or pass -allow-incomplete to publish it labelled incomplete", err)
	}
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
	label := ""
	if idx.Incomplete {
		label = " The replay is labelled incomplete."
	}
	fmt.Fprintf(stdout, "Published %s: %s, %s and %s in %s, with %s left out.%s Review every file before you publish it.\n",
		idx.CaseID, plural(live, "live frame", "live frames"), plural(cases, "case frame", "case frames"),
		plural(len(idx.Views), "case view", "case views"), *out, plural(pm.Skipped, "answer other than 200", "answers other than 200"),
		label)
	return nil
}

// maxRoutesFile bounds the route list file.
const maxRoutesFile = 64 << 10

// readRoutes reads the route list from name, or returns an empty list for
// an empty name.
func readRoutes(name string) (replay.Routes, error) {
	if name == "" {
		return replay.Routes{}, nil
	}
	b, err := offline.ReadPath(name, maxRoutesFile)
	if err != nil {
		return replay.Routes{}, fmt.Errorf("read the route list: %w", err)
	}
	return replay.ReadRoutes(bytes.NewReader(b))
}
