package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/DavidBachmann/nightwatch/internal/replay"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

const renderUsage = `usage: nightwatch demo render -public DIR -site DIR -about FILE [-links FILE] [-routes FILE]

render turns a public replay from nightwatch demo publish into a static
site for nightwatch demo serve. It reads only the files that the public
replay's public-manifest.json lists, checks each against its hash, and
reads each into its public type. It never reads a capture.

The site has these pages: the overview at /, the live view at /live, the
case list at /cases, the case at /cases/NW-n and About at /about. The
overview, the case list and the case page show the end of the run. A
player script replays the run in the browser: it answers the pages'
requests for their live JSON with the public frame of the playback
moment, swaps the case page for its snapshot of that moment, and shows
the Activity entries as their times pass. The display names come from
the public replay.

-about is a JSON object with a title, an intro and typed blocks: heading,
paragraph, links, detail and question. Text may use **bold** and
[label](url). -links is a JSON array of {"label", "url"} for the banner,
each an https address. -routes lists the operations that a page may name,
one per line, as for nightwatch demo publish. render refuses a site whose
pages or frames name any other operation.

The site directory must be new or empty. render writes the pages, the
frames, the hashed assets and site.json, and nothing when a step fails.

flags:
`

func runDemoRender(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo render", stderr)
	publicDir := fs.String("public", "", "the directory of a public replay from nightwatch demo publish (required)")
	siteDir := fs.String("site", "", "new or empty directory for the site (required)")
	aboutFile := fs.String("about", "", "JSON file of the About page (required)")
	linksFile := fs.String("links", "", "JSON file of the banner's links")
	routesFile := fs.String("routes", "", "file of the operations that the pages may name, one per line")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), renderUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("demo render: unexpected argument %q", fs.Arg(0))
	}
	if *publicDir == "" || *siteDir == "" || *aboutFile == "" {
		fs.Usage()
		return errors.New("demo render: -public, -site and -about are required")
	}
	about, err := os.ReadFile(*aboutFile)
	if err != nil {
		return fmt.Errorf("demo render: read the About page: %w", err)
	}
	var links []watchman.DemoLink
	if *linksFile != "" {
		b, err := os.ReadFile(*linksFile)
		if err != nil {
			return fmt.Errorf("demo render: read the links: %w", err)
		}
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&links); err != nil {
			return fmt.Errorf("demo render: the links are not a JSON array of label and url: %w", err)
		}
	}
	routes, err := readRoutes(*routesFile)
	if err != nil {
		return fmt.Errorf("demo render: %w", err)
	}
	m, err := replay.RenderSite(*publicDir, *siteDir, replay.SiteOptions{About: about, Links: links, Routes: routes})
	if err != nil {
		return fmt.Errorf("demo render: %w", err)
	}
	var size int64
	for _, f := range m.Files {
		size += f.Size
	}
	fmt.Fprintf(stdout, "Rendered %s with %s, %d bytes in all. Run nightwatch demo serve -site %s to check it.\n", *siteDir,
		plural(len(m.Files), "path", "paths"), size, *siteDir)
	return nil
}
