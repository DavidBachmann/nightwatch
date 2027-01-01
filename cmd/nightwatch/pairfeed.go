package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const pairFeedUsage = `usage: nightwatch pair-feed -mapping FILE -fly-app APP -environment ENV [-export FILE] [flags]

Pair a saved mapping with a Fly app's live log stream. It shows the app, the
environment and the route templates to accept in one preview, and after you
confirm it writes the feed entry into the detector config. The mapping file
stays as it is. It reaches no network.

flags:
`

// defaultFeedTokenEnv names the variable that holds the stream's read-only
// token on the detector Machine.
const defaultFeedTokenEnv = "NIGHTWATCH_FLY_LOGS_TOKEN"

type pairFeedFlags struct {
	mappingPath, mappingAt, exportPath, flyApp, environment string
	org, name, tokenEnv, server, routes, configPath         string
	yes, detectNewRoutes                                    bool
	// config is the detector config when it is not at configPath yet, and
	// signIn the sign-in section that the entry keeps.
	config []byte
	signIn config.FeedSignIn
	// mapping is the content of the mapping when mappingPath only names it.
	mapping []byte
	// copies says that the command itself copies the mapping to the detector.
	copies bool
}

func runPairFeed(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pair-feed", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, pairFeedUsage)
		fs.PrintDefaults()
	}
	var f pairFeedFlags
	fs.StringVar(&f.mappingPath, "mapping", "", "the mapping that investigate -save-mapping wrote (required)")
	fs.StringVar(&f.mappingAt, "mapping-at", "", "where the detector reads the mapping, when not at -mapping, such as /data/mapping.json")
	fs.StringVar(&f.exportPath, "export", "", "the log export that the mapping came from; its route templates are offered")
	fs.StringVar(&f.flyApp, "fly-app", "", "the Fly app that writes the logs (required)")
	fs.StringVar(&f.environment, "environment", "", `the app's environment, such as "production" (required)`)
	fs.StringVar(&f.org, "org", "personal", "the Fly organization slug, the stream's user")
	fs.StringVar(&f.name, "name", "", "the feed's name in the detector (default the app)")
	fs.StringVar(&f.tokenEnv, "token-env", defaultFeedTokenEnv, "the variable that holds the read-only token on the detector Machine")
	fs.StringVar(&f.server, "server", "", "the stream's NATS server (default "+feed.DefaultServer+")")
	fs.StringVar(&f.routes, "routes", "", "comma-separated route templates to accept; without it, every template in the export that holds no value of another one")
	fs.StringVar(&f.configPath, "config", "", "the detector config to add the feed to; without it, the entry goes to stdout")
	fs.BoolVar(&f.detectNewRoutes, "detect-new-routes", false,
		"store completions on other route templates as unapproved, so the baseline can see a new operation")
	fs.BoolVar(&f.yes, "yes", false, "pair without asking, after the preview")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("pair-feed: unexpected argument %q", fs.Arg(0))
	}
	if f.mappingPath == "" || f.flyApp == "" || f.environment == "" {
		fs.Usage()
		return errors.New("pair-feed: -mapping, -fly-app and -environment are required")
	}
	s := session{interactive: isTerminal(os.Stdin), in: bufio.NewReader(os.Stdin), out: stderr}
	return pairFeed(context.Background(), f, s, stdout, stderr)
}

// routeCount is one operation seen in the export.
type routeCount struct {
	operation, route string
	completions      int
}

// acceptedRoute is one confirmed route template and the operations on it
// that the export holds.
type acceptedRoute struct {
	route string
	seen  []routeCount
}

// feedPairing is what the preview shows and what confirmation writes.
type feedPairing struct {
	entry    config.Feed
	mapping  observe.Mapping
	accepted []acceptedRoute
	// excluded lists the export's operations outside the accepted routes,
	// as the feed would store them: never with a word that the accepted
	// templates do not hold. See observe.ApprovedRoutes.
	excluded []routeCount
	// valueLines counts the export's completions whose route field carried
	// a value, and longLines those whose stored route would be too long.
	// The feed stores neither.
	valueLines, longLines int
	// words are the routes of valueLines whose only other segments are common
	// route words, such as /v1/orders/export beside /v1/orders/:id.
	words []string
	// fromExport says that the routes came from the export.
	fromExport bool
	stats      *observe.Stats
	// localMapping is the mapping file on this computer.
	localMapping string
	configPath   string
	config       []byte
	copies       bool
	// replaces says that the config already pairs a feed of this name.
	replaces bool
}

func pairFeed(ctx context.Context, f pairFeedFlags, s session, stdout, stderr io.Writer) error {
	p, err := preparePairing(ctx, f)
	if err != nil {
		return fmt.Errorf("pair-feed: %w", err)
	}
	fmt.Fprint(stderr, p.text())
	switch {
	case f.yes:
	case !s.interactive:
		return errors.New("pair-feed: read the preview, then run again with -yes to pair")
	default:
		ok, err := s.confirm("Pair this feed?", false)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(stderr, "Nothing was paired.")
			return nil
		}
	}
	if f.configPath == "" {
		b, err := json.MarshalIndent(p.entry, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s\n", b)
		fmt.Fprintln(stderr, `Add this entry to "feeds" in the detector config.`)
		return nil
	}
	if err := writeFeedEntry(f.configPath, p.entry); err != nil {
		return fmt.Errorf("pair-feed: %w", err)
	}
	fmt.Fprintf(stderr, "Paired %s in %s. Deploy the detector, then run nightwatch coverage.\n", p.entry.FlyApp, f.configPath)
	return nil
}

func preparePairing(ctx context.Context, f pairFeedFlags) (feedPairing, error) {
	data := f.mapping
	if data == nil {
		var err error
		if data, err = os.ReadFile(f.mappingPath); err != nil {
			return feedPairing{}, err
		}
	}
	m, err := observe.ParseMapping(data)
	if err != nil {
		return feedPairing{}, err
	}
	if !feed.ValidFlyApp(f.flyApp) {
		return feedPairing{}, errors.New("-fly-app must be a Fly app name: lowercase letters, digits and '-'")
	}
	p := feedPairing{mapping: m, localMapping: f.mappingPath, configPath: f.configPath, config: f.config, copies: f.copies}
	seen := map[string]*routeCount{}
	if f.exportPath != "" {
		// An export of Fly envelopes names the paired app, which a mapping
		// with a temporary source label does not know yet.
		read := m
		if read.FlyApp == "" {
			read.FlyApp = f.flyApp
		}
		imp, err := observe.ReadFile(ctx, f.exportPath, read, observe.ReadOptions{})
		if err != nil {
			return feedPairing{}, err
		}
		for _, o := range imp.Observations {
			c := seen[o.Operation]
			if c == nil {
				_, route, _ := strings.Cut(o.Operation, " ")
				c = &routeCount{operation: o.Operation, route: route}
				seen[o.Operation] = c
			}
			c.completions++
		}
		p.stats = &imp.Stats
	}

	routes := splitList(f.routes)
	if len(routes) == 0 && len(m.AllowedRoutes) == 0 {
		// A template that fits another one in the export with a literal
		// where that one has a placeholder carried a value, so it is never
		// offered.
		var all []string
		for _, c := range seen {
			all = append(all, c.route)
		}
		values := observe.NewApprovedRoutes(all)
		for _, c := range seen {
			if !slices.Contains(routes, c.route) && !values.CarriesValue(c.route) {
				routes = append(routes, c.route)
			}
		}
		slices.Sort(routes)
		p.fromExport = true
	}
	switch {
	case len(routes) > 0 || len(m.AllowedRoutes) > 0:
	case p.stats != nil:
		return feedPairing{}, errors.New("the export holds no completion that the mapping accepts; nightwatch investigate on it shows why")
	default:
		return feedPairing{}, errors.New("no route template to accept: give the export that the mapping came from with -export, or name templates with -routes")
	}
	if _, err := observe.Bind(m, observe.Binding{FlyApp: f.flyApp, Environment: f.environment, Routes: routes}); err != nil {
		return feedPairing{}, err
	}
	if f.detectNewRoutes && m.Fields.RawURL != "" {
		return feedPairing{}, errors.New("-detect-new-routes needs a mapping with a route template field; this mapping reads raw paths, which never become templates")
	}
	accept := slices.Clone(routes)
	if len(accept) == 0 {
		accept = slices.Clone(m.AllowedRoutes)
	}
	slices.Sort(accept)
	for _, route := range accept {
		a := acceptedRoute{route: route}
		for _, c := range seen {
			if c.route == route {
				a.seen = append(a.seen, *c)
			}
		}
		slices.SortFunc(a.seen, func(x, y routeCount) int { return strings.Compare(x.operation, y.operation) })
		p.accepted = append(p.accepted, a)
	}
	approved := observe.NewApprovedRoutes(accept)
	excluded := map[string]*routeCount{}
	for _, c := range seen {
		if slices.Contains(accept, c.route) {
			continue
		}
		if approved.CarriesValue(c.route) {
			p.valueLines += c.completions
			if approved.OnlyRouteWords(c.route) && !slices.Contains(p.words, c.route) {
				p.words = append(p.words, c.route)
			}
			continue
		}
		route, ok := approved.NewRoute(c.route)
		if !ok {
			p.longLines += c.completions
			continue
		}
		method, _, _ := strings.Cut(c.operation, " ")
		op := method + " " + route
		if excluded[op] == nil {
			excluded[op] = &routeCount{operation: op, route: route}
		}
		excluded[op].completions += c.completions
	}
	for _, c := range excluded {
		p.excluded = append(p.excluded, *c)
	}
	slices.Sort(p.words)
	slices.SortFunc(p.excluded, func(x, y routeCount) int { return strings.Compare(x.operation, y.operation) })

	name := f.name
	if name == "" {
		name = f.flyApp
	}
	at := f.mappingAt
	if at == "" {
		if at, err = filepath.Abs(f.mappingPath); err != nil {
			return feedPairing{}, err
		}
	}
	sum := sha256.Sum256(data)
	p.entry = config.Feed{
		Name: name, FlyApp: f.flyApp, Environment: f.environment, OrgSlug: f.org, TokenEnv: f.tokenEnv,
		MappingPath: at, MappingSHA256: hex.EncodeToString(sum[:]), AllowedRoutes: routes, ServerURL: f.server,
		DetectNewRoutes: f.detectNewRoutes, SignIn: f.signIn,
	}
	if p.entry.AllowedRoutes == nil {
		p.entry.AllowedRoutes = []string{}
	}
	if err := p.checkMerged(); err != nil {
		return feedPairing{}, err
	}
	return p, nil
}

// checkMerged runs the detector's feed checks on the feeds that the config will
// hold after the write, so pairing never writes an entry that the detector
// refuses. Secrets and mapping files stay out of the check: they live on
// the detector Machine.
func (p *feedPairing) checkMerged() error {
	feeds := []config.Feed{p.entry}
	if p.configPath != "" {
		data := p.config
		if data == nil {
			var err error
			if data, err = os.ReadFile(p.configPath); err != nil {
				return err
			}
		}
		_, _, existing, err := feedsValue(data)
		if err != nil {
			return fmt.Errorf("%s: %w", p.configPath, err)
		}
		feeds = feeds[:0]
		for i, raw := range existing {
			var f config.Feed
			if err := json.Unmarshal(raw, &f); err != nil {
				return fmt.Errorf("%s: feeds[%d]: %w", p.configPath, i, err)
			}
			if f.Name == p.entry.Name {
				f, p.replaces = p.entry, true
			}
			feeds = append(feeds, f)
		}
		if !p.replaces {
			feeds = append(feeds, p.entry)
		}
	}
	if err := config.CheckFeeds(feeds); err != nil {
		return fmt.Errorf("the detector config would refuse this feed:\n%w", err)
	}
	return nil
}

// text is the one-step preview: the binding, the routes, the trust that the
// mapping keeps, the token's reach and when coverage starts.
func (p feedPairing) text() string {
	e := p.entry
	server := e.ServerURL
	if server == "" {
		server = feed.DefaultServer
	}
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "%s in %s\tPair a live feed: preview\n\n", e.FlyApp, e.Environment)
	fmt.Fprintf(tw, "Subject\t%s on %s\n", feed.Subject(e.FlyApp), server)
	if p.mapping.Source == e.FlyApp {
		fmt.Fprintf(tw, "Mapping\t%s, unchanged.\n", filepath.Base(p.localMapping))
	} else {
		fmt.Fprintf(tw, "Mapping\t%s, unchanged. Its source label %s becomes %s.\n", filepath.Base(p.localMapping), p.mapping.Source, e.FlyApp)
	}
	fmt.Fprintf(tw, "Trusted\t%s\n", trustedText(p.mapping))
	switch {
	case len(e.AllowedRoutes) == 0:
		fmt.Fprintf(tw, "Accept\tthe %d route templates that the mapping lists:\n", len(p.accepted))
	case p.fromExport:
		fmt.Fprintf(tw, "Accept\t%d route templates seen in the export:\n", len(p.accepted))
	default:
		fmt.Fprintf(tw, "Accept\t%d route templates:\n", len(p.accepted))
	}
	for _, a := range p.accepted {
		switch {
		case p.stats == nil:
			fmt.Fprintf(tw, "\t  %s\n", a.route)
		case len(a.seen) == 0:
			fmt.Fprintf(tw, "\t  %s\tnot in the export\n", a.route)
		}
		for _, c := range a.seen {
			fmt.Fprintf(tw, "\t  %s\t%d completions in the export\n", c.operation, c.completions)
		}
	}
	if e.DetectNewRoutes {
		fmt.Fprintf(tw, "Other\tlines on another route template: stored as unapproved, so the baseline can see a new operation.\n")
		fmt.Fprintf(tw, "\tWatches ignore them. A stored route keeps only the words and placeholders of the accepted\n")
		fmt.Fprintf(tw, "\ttemplates. %s stands for every other part, also a placeholder name that they do not hold.\n", observe.UnknownSegment)
	} else {
		fmt.Fprintf(tw, "Exclude\tlines on any other route: counted, never stored\n")
	}
	unknown := false
	for _, c := range p.excluded {
		unknown = unknown || strings.Contains(c.route, observe.UnknownSegment)
		if e.DetectNewRoutes {
			fmt.Fprintf(tw, "\t  %s\t%d completions in the export, stored as unapproved\n", c.operation, c.completions)
		} else {
			fmt.Fprintf(tw, "\t  %s\t%d completions in the export\n", c.operation, c.completions)
		}
	}
	if unknown && !e.DetectNewRoutes {
		fmt.Fprintf(tw, "\t%s stands for a part that no accepted template holds.\n", observe.UnknownSegment)
	}
	if p.valueLines > 0 {
		fmt.Fprintf(tw, "\t  %d completions in the export hold another word where an accepted template has a placeholder: counted only\n", p.valueLines)
		if len(p.words) > 0 && !p.copies {
			fmt.Fprintf(tw, "\tThese may be fixed routes of your app: %s\n", strings.Join(p.words, ", "))
			fmt.Fprintf(tw, "\tTo accept one, name it and every other route in -routes.\n")
		}
	}
	if st := p.stats; st != nil {
		if n := st.Rejected + st.UnsupportedMethod + st.UnsupportedStatus + st.OutsideRoutes + st.AmbiguousRoutes + p.longLines; n > 0 {
			fmt.Fprintf(tw, "\t  %d more completion lines in the export had no accepted route or a rejected field\n", n)
		}
	}
	fmt.Fprintf(tw, "Access\ta read-only token for the Fly organization %s, from %s on the detector Machine.\n", e.OrgSlug, e.TokenEnv)
	fmt.Fprintf(tw, "\tThe token can read every app in the organization. The detector subscribes to %s only.\n", e.FlyApp)
	fmt.Fprintf(tw, "Coverage\t\"Waiting for first verified request\" until the detector stores a completion from %s\n", e.FlyApp)
	fmt.Fprintf(tw, "\tand reads it back for %s. Lines from other apps, staging too, never count.\n", e.Environment)
	fmt.Fprintf(tw, "Detector\treads the mapping at %s and refuses it if the file changes.\n", e.MappingPath)
	if abs, err := filepath.Abs(p.localMapping); !p.copies && (err != nil || abs != e.MappingPath) {
		fmt.Fprintf(tw, "\tCopy %s there before the detector starts.\n", p.localMapping)
	}
	switch {
	case p.configPath == "":
		fmt.Fprintf(tw, "Config\tnone given: the entry goes to standard output\n")
	case p.replaces:
		fmt.Fprintf(tw, "Config\t%s: replaces the feed %s\n", p.configPath, e.Name)
	default:
		fmt.Fprintf(tw, "Config\t%s: adds the feed %s\n", p.configPath, e.Name)
	}
	fmt.Fprintln(tw)
	tw.Flush()
	return b.String()
}

// trustedText names the fields that the owner trusted in the mapping.
func trustedText(m observe.Mapping) string {
	var out []string
	for _, ref := range []struct{ label, path string }{
		{"credential", m.Fields.CredentialRef}, {"integration", m.Fields.IntegrationRef}, {"tenant", m.Fields.TenantRef},
	} {
		if ref.path != "" && slices.Contains(m.TrustedFields, ref.path) {
			out = append(out, ref.label+" ("+ref.path+")")
		}
	}
	if len(out) == 0 {
		return "none: no credential or tenant field"
	}
	return strings.Join(out, ", ")
}

// writeFeedEntry puts the feed into the "feeds" array of the config at
// path, in place of a feed with the same name. It changes only that array,
// so the rest of the file keeps its order and its formatting.
func writeFeedEntry(path string, entry config.Feed) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	out, err := withFeedEntry(data, entry)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func withFeedEntry(data []byte, entry config.Feed) ([]byte, error) {
	start, end, feeds, err := feedsValue(data)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	replaced := false
	for i, f := range feeds {
		var named struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(f, &named) == nil && named.Name == entry.Name {
			feeds[i], replaced = raw, true
		}
	}
	if !replaced {
		feeds = append(feeds, raw)
	}
	list, err := json.Marshal(feeds)
	if err != nil {
		return nil, err
	}
	var value bytes.Buffer
	if err := json.Indent(&value, list, "  ", "  "); err != nil {
		return nil, err
	}
	if start < 0 {
		body := bytes.TrimRight(data[:end], " \t\r\n")
		sep := ","
		if bytes.HasSuffix(body, []byte("{")) {
			sep = ""
		}
		return slices.Concat(body, []byte(sep+"\n  \"feeds\": "), value.Bytes(), []byte("\n"), data[end:]), nil
	}
	return slices.Concat(data[:start], value.Bytes(), data[end:]), nil
}

// feedsValue finds the "feeds" value of a top-level JSON object. start and
// end bound the value; without one, start is -1 and end is the offset of
// the closing brace.
func feedsValue(data []byte) (start, end int, feeds []json.RawMessage, err error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return 0, 0, nil, errors.New("the config is not a JSON object")
	}
	start = -1
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return 0, 0, nil, err
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return 0, 0, nil, err
		}
		if tok == "feeds" {
			end = int(dec.InputOffset())
			start = end - len(raw)
			if err := json.Unmarshal(raw, &feeds); err != nil {
				return 0, 0, nil, errors.New(`"feeds" is not a list`)
			}
		}
	}
	closing := int(dec.InputOffset())
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return 0, 0, nil, errors.New("the config is not a JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return 0, 0, nil, errors.New("the config holds data after its object")
	}
	if start < 0 {
		end = closing + bytes.IndexByte(data[closing:], '}')
	}
	return start, end, feeds, nil
}
