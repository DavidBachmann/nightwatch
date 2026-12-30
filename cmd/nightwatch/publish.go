package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/DavidBachmann/nightwatch/internal/offline"
	"github.com/DavidBachmann/nightwatch/internal/replay"
)

const publishUsage = `usage: nightwatch demo publish -capture DIR -case NW-n -out DIR -app-name NAME -vendor-name NAME [-routes FILE]
       [-allow-no-live-case] [-allow-incomplete]

publish converts a private capture from nightwatch demo capture into
public frames for a read-only replay. It reads only the files that the
capture's manifest.json lists, as regular files inside the capture, and
checks each against its hash.

It converts every frame of the live view and of the case page, and every
case view, into public types. A public type holds only counts, times,
states from fixed sets, case IDs, evidence IDs, fixed labels and the two
display names below. Every sentence comes from a fixed template. No
operator name, delivery destination, error text, model text, model ID,
Sprite name, evidence data or name from the detector's config is copied. A
value that publish cannot prove safe stops the whole run, and the error
names the file and the field. Answers other than 200 and the saved HTML
pages are left out. publish replays only two kinds of case: a request
surge of the followed key, and a surge of failed sign-ins.

-case names the case that you approve for the replay. It must be the
case of the capture. Every frame must show that case, or no case. A
frame of the live view that shows an earlier case, from before the
captured case appeared, keeps its window and its feed, and loses that
case. A live view that shows another case after the captured case
appeared stops the run. A frame of the live view whose window lies
before the case's window is left out, and a closed window or a refusal
count of such a period leaves its frame. So the replay never shows the
traffic of another period as the traffic of this case.

A frame of the live view must show the case. With -allow-no-live-case,
publish also converts a capture whose live view never shows it. publish
prints how many live frames lost another case and how many show the
case, and writes these counts into the review notes of
public-manifest.json. No page of the site shows them.

The capture must have stopped because the case reached a final state,
and its end must show one agreed final state: the last frame of the live
view, the last case frame and the case view of the end. A read of the
end that failed counts as no end, also when an older answer exists.
With -allow-incomplete, publish also converts such a capture, and the
replay says on every page that it is incomplete.

A session or an account of a sign-in case shows only by a replay-local
name, such as "Session 3" and "Account 1", which counts up in the order
of the session list. The detector's references never reach a file. An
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
	caseID := fs.String("case", "", "the case that you approve for the replay, such as NW-42; it must be the capture's case (required)")
	out := fs.String("out", "", "new or empty directory for the public replay (required)")
	app := fs.String("app-name", "", "display name of the application whose key the live view follows, such as \"Booking API\" (required)")
	vendor := fs.String("vendor-name", "", "display name of the vendor who holds the key, such as \"Acme Analytics\" (required)")
	routesFile := fs.String("routes", "", "file of the operations that the frames may name, one per line, such as GET /v1/records")
	noLiveCase := fs.Bool("allow-no-live-case", false, "publish a capture whose live view never shows the case")
	incomplete := fs.Bool("allow-incomplete", false, "publish a capture whose end shows no agreed final state of the case, labelled incomplete")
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
	if *captureDir == "" || *caseID == "" || *out == "" || *app == "" || *vendor == "" {
		fs.Usage()
		return errors.New("demo publish: -capture, -case, -out, -app-name and -vendor-name are required")
	}
	routes, err := readRoutes(*routesFile)
	if err != nil {
		return fmt.Errorf("demo publish: %w", err)
	}
	pm, idx, err := replay.Publish(*captureDir, *out, replay.Names{App: *app, Vendor: *vendor}, routes,
		replay.PublishOptions{CaseID: *caseID, AllowNoLiveCase: *noLiveCase, AllowIncomplete: *incomplete})
	switch {
	case errors.Is(err, replay.ErrIncomplete):
		return fmt.Errorf("demo publish: %w; capture the case to its end, or pass -allow-incomplete to publish it labelled incomplete", err)
	case errors.Is(err, replay.ErrNoLiveCase):
		return fmt.Errorf("demo publish: %w; check that this is the case to publish, or pass -allow-no-live-case", err)
	case err != nil:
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
	r := pm.Review
	shown := fmt.Sprintf("%s show %s.", plural(r.CaseShown, "live frame", "live frames"), idx.CaseID)
	switch r.CaseShown {
	case 0:
		shown = fmt.Sprintf("No live frame shows %s.", idx.CaseID)
	case 1:
		shown = fmt.Sprintf("1 live frame shows %s.", idx.CaseID)
	}
	fmt.Fprintf(stdout, "Review notes: %s %s showed another case, which publish removed. %s from before the case's window left "+
		"the replay. %s lost the counts of an earlier window.\n", shown, plural(r.OtherCaseStripped, "live frame", "live frames"),
		plural(r.EarlierDropped, "live frame", "live frames"), plural(r.EarlierTrimmed, "live frame", "live frames"))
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
