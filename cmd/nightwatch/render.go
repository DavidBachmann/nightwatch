package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/DavidBachmann/nightwatch/internal/offline"
	"github.com/DavidBachmann/nightwatch/internal/replay"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// The bounds of the banner's links.
const (
	maxLinksFile = 64 << 10
	maxLinks     = 8
)

const renderUsage = `usage: nightwatch demo render -public DIR -site DIR -about FILE [-links FILE] [-routes FILE]

render turns a public replay from nightwatch demo publish into a static
site for nightwatch demo serve. It reads only the files that the public
replay's public-manifest.json lists, as regular files inside the
directory, checks each against its hash, and reads each strictly into its
public type. Each file must be in the exact JSON form that publish
writes. Then it checks each frame and case view as the converters of
nightwatch demo publish do, byte for byte, the index against the frames,
that every frame shows the replay's case, and that the end of the run
shows one agreed final state unless the replay is labelled incomplete.
It trusts nothing else of the files. It never reads a capture.

The site has these pages: the overview at /, the live view at /live, the
case list at /cases, the case at /cases/NW-n and About at /about. The
overview, the case list and the case page show the end of the run. A
player script replays the run in the browser: it answers the pages'
requests for their live JSON with the public frame of the playback
moment, swaps the case page for its snapshot of that moment, and shows
the Activity entries as their times pass. The display names come from
the public replay.

-about is a JSON object with a title, an intro and typed blocks: heading,
paragraph, links, detail and question, at most 256 KiB and 64 blocks.
Text may use **bold** and [label](url). -links is a JSON array of up to 8
{"label", "url"} for the banner, each an https address. -routes lists
the operations that a page may name, one per line, as for nightwatch demo
publish. render refuses a site whose pages or frames name any other
operation, and About content whose visible text does, with the bold and
link markup taken out.

The site directory must be new or empty. render writes the pages, the
frames, the hashed assets and site.json, and nothing when a step fails.
It stops before it writes a site over the size that nightwatch demo
serve loads, and it bounds the case page snapshots and the Activity.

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
	about, err := offline.ReadPath(*aboutFile, watchman.MaxAboutBytes)
	if err != nil {
		return fmt.Errorf("demo render: read the About page: %w", err)
	}
	var links []watchman.DemoLink
	if *linksFile != "" {
		b, err := offline.ReadPath(*linksFile, maxLinksFile)
		if err != nil {
			return fmt.Errorf("demo render: read the links: %w", err)
		}
		if err := offline.Decode(b, &links); err != nil {
			return fmt.Errorf("demo render: the links are not a JSON array of label and url: %w", err)
		}
		if len(links) > maxLinks {
			return fmt.Errorf("demo render: the banner holds at most %d links", maxLinks)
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
