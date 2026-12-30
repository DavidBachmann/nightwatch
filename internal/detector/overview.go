package detector

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
)

// overviewView is the data of the overview page: whether the detector can see
// right now, and whether anything needs a person. Every fact comes from
// the store and the coverage view. Tone, Icon and Label sum up the page.
type overviewView struct {
	Installation string
	Tone         string
	Icon         string
	Label        string
	Status       string
	Cards        []healthCard
	Cases        []IncidentSummary
	Followed     *followedView
	// Setup says how to name a credential to follow while none is
	// configured.
	Setup string
}

// healthCard is one health card. Tone names the meaning of its pill:
// healthy, gap, unexplained or neutral.
type healthCard struct {
	ID    string
	Title string
	Icon  string
	Tone  string
	Pill  string
	Value string
	Lines []string
}

// followedView is the followed credential's current window, small.
type followedView struct {
	Name      string
	Operation string
	Window    *LiveWindow
	Chart     miniChart
}

// miniChart is the followed credential's bars as SVG coordinates in a
// Width by Height box. Usual is nil while the baseline learns.
type miniChart struct {
	Width, Height int
	Base          int
	Bars          []miniBar
	Threshold     float64
	Usual         *float64
	Label         string
}

// miniBar is one window of a miniChart. Class names the bar's kind as the
// live chart does: ordinary, other, missing or now.
type miniBar struct {
	X, Y, W, H float64
	Center     float64
	Value      string
	Time       string
	Class      string
}

func (w *Detector) handleOverviewPage(rw http.ResponseWriter, r *http.Request, s *session) {
	v, err := w.overview(r.Context())
	if err != nil {
		w.log.Error("read the overview", "err", err)
		http.Error(rw, "The overview could not be read.", http.StatusServiceUnavailable)
		return
	}
	list, err := w.incidentList(r)
	if err != nil {
		http.Error(rw, "Incidents could not be read.", http.StatusServiceUnavailable)
		return
	}
	needsHuman := 0
	for _, c := range list {
		if c.State == string(cases.StateResolved) {
			continue
		}
		v.Cases = append(v.Cases, c)
		if c.State == string(cases.StateNeedsHuman) {
			needsHuman++
		}
	}
	v.Status += " " + openCasesText(len(v.Cases), needsHuman)
	switch {
	case needsHuman > 0:
		v.Tone, v.Icon, v.Label = toneUnexplained, "alert", "Needs a person"
	case len(v.Cases) > 0 && v.Tone == toneHealthy:
		v.Tone, v.Icon, v.Label = toneNeutral, "progress", "Checking a case"
	}
	w.writePage(rw, "overview", w.shell(s, "overview", "Overview", crumb{Label: "Overview"}), v)
}

func openCasesText(open, needsHuman int) string {
	switch {
	case open == 0:
		return "No open cases."
	case open == 1 && needsHuman == 1:
		return "1 open case needs a person."
	case open == 1:
		return "1 open case."
	case needsHuman == 0:
		return thousands(open) + " open cases."
	}
	return fmt.Sprintf("%s open cases, %s need a person.", thousands(open), thousands(needsHuman))
}

// overview builds the overview without the cases.
func (w *Detector) overview(ctx context.Context) (overviewView, error) {
	now := w.clock.Now().UTC()
	v := overviewView{Installation: w.installation(), Tone: toneHealthy, Icon: "check-circle", Label: "Healthy"}
	cov, err := w.coverage(ctx)
	if err != nil {
		return v, err
	}
	var fc *FeedCoverage
	if i := slices.IndexFunc(cov.Feeds, func(f FeedCoverage) bool { return f.Name == w.live.Feed }); i >= 0 {
		fc = &cov.Feeds[i]
	} else if len(cov.Feeds) > 0 {
		fc = &cov.Feeds[0]
	}
	delivery, err := w.deliveryCard(ctx)
	if err != nil {
		return v, err
	}
	answer, found, err := w.store.LastAnswer(ctx)
	if err != nil {
		return v, err
	}
	v.Cards = []healthCard{feedCard(fc), w.baselineCard(fc), delivery, investigatorCard(answer, found)}
	v.Status = "The detector watches no paired feed yet."
	if fc != nil {
		v.Status = fmt.Sprintf("Watching %s. %s.", fc.FlyApp, feedStateText(*fc))
	}
	for _, c := range v.Cards {
		switch {
		case c.Tone == toneUnexplained:
			v.Tone, v.Icon, v.Label = toneUnexplained, "alert", "Needs a person"
		case c.Tone == toneGap && v.Tone == toneHealthy:
			v.Tone, v.Icon, v.Label = toneGap, "gap", "Cannot fully see"
		}
	}
	if v.Followed, v.Setup, err = w.followed(ctx, now); err != nil {
		return v, err
	}
	return v, nil
}

func feedVerified(fc FeedCoverage) bool {
	return fc.State == string(feed.StateReceiving) && fc.FirstVerifiedRequest != nil
}

// feedStateText is the feed's state as one clause, as the live view says
// it.
func feedStateText(fc FeedCoverage) string {
	if feedVerified(fc) {
		return fc.StateLabel + ", verified by read-back"
	}
	return fc.StateLabel
}

// feedPills are the short pill labels of the feed states.
var feedPills = map[string]string{
	string(feed.StateImpaired):      "Impaired",
	string(feed.StateMissingFields): "Fields missing",
	string(feed.StateWaiting):       "Waiting",
	string(feed.StateUnverified):    "Unverified",
	string(feed.StateReceiving):     "Receiving",
}

func feedCard(fc *FeedCoverage) healthCard {
	c := healthCard{ID: "feed", Title: "Feed", Icon: "feed"}
	if fc == nil {
		c.Tone, c.Pill, c.Value = toneGap, "No feed", "No paired feed"
		c.Lines = []string{"Pair a feed with nightwatch pair-feed, then restart the detector."}
		return c
	}
	c.Tone, c.Pill, c.Value = toneGap, feedPills[fc.State], fc.StateLabel
	if feedVerified(*fc) {
		c.Tone = toneHealthy
		c.Lines = append(c.Lines, "Verified by read-back since "+shortTime(*fc.FirstVerifiedRequest)+".")
	} else {
		c.Lines = append(c.Lines, "Reason: "+codeText(fc.Reason)+".")
	}
	if t := fc.LastValidObservation; t != nil {
		c.Lines = append(c.Lines, "Last request stored "+shortTime(*t)+".")
	}
	c.Lines = append(c.Lines, gapText(fc.Gaps))
	return c
}

// codeText turns a fixed code such as not_connected into words.
func codeText(code string) string { return strings.ReplaceAll(code, "_", " ") }

// gapText names the newest gap of a feed. Gaps come newest first.
func gapText(gaps []GapReport) string {
	if len(gaps) == 0 {
		return "No gap recorded."
	}
	g := gaps[0]
	if g.End == nil {
		return fmt.Sprintf("Open gap since %s: %s.", shortTime(g.Start), codeText(g.Reason))
	}
	return fmt.Sprintf("Last gap %s to %s: %s.", shortTime(g.Start), clockMinute(*g.End)+" UTC", codeText(g.Reason))
}

func (w *Detector) baselineCard(fc *FeedCoverage) healthCard {
	c := healthCard{ID: "baseline", Title: "Baseline", Icon: "layers"}
	if fc == nil {
		c.Tone, c.Pill, c.Value = toneNeutral, "Off", "Not running"
		c.Lines = []string{"The baseline needs a paired feed."}
		return c
	}
	b := fc.Baseline
	compares := fmt.Sprintf("It compares each %s window with the same window in the %d earlier %s.", durationText(w.baseline.window),
		b.PriorWindows, periodsText(w.baseline.period))
	switch b.State {
	case BaselineComparing:
		c.Tone, c.Pill = toneHealthy, "Ready"
		c.Value = fmt.Sprintf("%d of %d earlier windows ordinary", b.OrdinaryPriors, b.PriorWindows)
		c.Lines = []string{compares}
	case BaselineImpaired:
		c.Tone, c.Pill, c.Value = toneGap, "Impaired", "Last window not fully checked"
		c.Lines = []string{"Reason: " + codeText(b.Reason) + "."}
	default:
		c.Tone, c.Pill = toneGap, "Learning"
		c.Value = fmt.Sprintf("%d of the %d ordinary earlier windows it needs", b.OrdinaryPriors, b.NeededPriors)
		c.Lines = []string{compares, "Until then, a surge must pass a fixed floor."}
	}
	if b.LastWindowStart != nil && b.LastWindowEnd != nil {
		c.Lines = append(c.Lines, fmt.Sprintf("Last window %s to %s UTC.", clockMinute(*b.LastWindowStart), clockMinute(*b.LastWindowEnd)))
	}
	if b.Warning != "" {
		c.Lines = append(c.Lines, b.Warning)
	}
	return c
}

// durationText names a window length in words, such as "5-minute".
func durationText(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%d-hour", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%d-minute", d/time.Minute)
	}
	return d.String()
}

// periodsText names the earlier periods, such as "hours" or "days".
func periodsText(d time.Duration) string {
	switch d {
	case time.Hour:
		return "hours"
	case 24 * time.Hour:
		return "days"
	case 7 * 24 * time.Hour:
		return "weeks"
	}
	return "periods of " + d.String()
}

// deliveryCard shows the last page or test page that the notifier's
// provider accepted. A failed newest incident page outranks it, because no
// person got that page.
func (w *Detector) deliveryCard(ctx context.Context) (healthCard, error) {
	c := healthCard{ID: "delivery", Title: "Delivery", Icon: "send"}
	last, lastFound, err := w.store.LastPage(ctx)
	if err != nil {
		return c, err
	}
	accepted, acceptedFound, err := w.store.LastAcceptedPage(ctx)
	if err != nil {
		return c, err
	}
	switch {
	case lastFound && last.Status == cases.DeliveryFailed:
		c.Tone, c.Pill, c.Value = toneUnexplained, "Failed", "Page for "+last.CaseID+" failed"
		c.Lines = []string{fmt.Sprintf("After %d attempts, %s. No person got this page. Check the notifier.", last.Attempts,
			shortTime(last.At))}
		if last.MayHaveArrived {
			c.Pill, c.Value = "Unconfirmed", "Page for "+last.CaseID+" is unconfirmed"
			c.Lines = []string{unconfirmedPage + " Check receipt and ok of the channel in the notifier config."}
		}
	case acceptedFound:
		c.Tone, c.Pill = toneHealthy, "Delivered"
		if accepted.CaseID == "" {
			c.Value = "Test page accepted"
			c.Lines = []string{"The notifier's provider accepted it " + shortTime(accepted.At) + "."}
		} else {
			c.Value = "Page accepted"
			c.Lines = []string{fmt.Sprintf("The notifier's provider accepted the page for %s %s.", accepted.CaseID, shortTime(accepted.At))}
		}
		if lastFound && last.Status == cases.DeliveryPending {
			c.Lines = append(c.Lines, "The page for "+last.CaseID+" waits to go out.")
		}
	case lastFound:
		c.Tone, c.Pill, c.Value = toneNeutral, "Waiting", "First page waits to go out"
		c.Lines = []string{"The page for " + last.CaseID + " is held or sending."}
	default:
		c.Tone, c.Pill, c.Value = toneNeutral, "None yet", "No page sent yet"
		c.Lines = []string{"Send a test page with nightwatch test-page to check the route to a person."}
	}
	return c, nil
}

func investigatorCard(a cases.LastAnswer, found bool) healthCard {
	c := healthCard{ID: "investigator", Title: "Investigator", Icon: "search"}
	if !found {
		c.Tone, c.Pill, c.Value = toneNeutral, "None yet", "No answer yet"
		c.Lines = []string{"The investigator answers when a case needs an investigation."}
		return c
	}
	on := fmt.Sprintf("On %s, %s.", a.CaseID, shortTime(a.ReceivedAt))
	switch a.Verification {
	case cases.Verified:
		c.Tone, c.Pill, c.Value = toneHealthy, "Verified", "Last answer verified"
		c.Lines = []string{on, "The detector checked it against the evidence."}
	case cases.Rejected:
		c.Tone, c.Pill, c.Value = toneGap, "Rejected", "Last answer rejected"
		c.Lines = []string{on, "The detector showed the deterministic report instead."}
	default:
		c.Tone, c.Pill, c.Value = toneGap, "Unchecked", "Last answer unchecked"
		c.Lines = []string{on, "The detector could not check it against the evidence."}
	}
	return c
}

// pillIcon is the icon of a pill tone.
func pillIcon(tone string) string {
	switch tone {
	case toneHealthy:
		return "check-circle"
	case toneGap:
		return "gap"
	case toneUnexplained:
		return "alert"
	}
	return "circle"
}

// followed counts the followed credential's current window for the
// overview. It reads no evidence: only the live view does.
func (w *Detector) followed(ctx context.Context, now time.Time) (*followedView, string, error) {
	l := w.live
	if !l.Enabled() {
		return nil, liveSetup, nil
	}
	i := slices.IndexFunc(w.feeds, func(f config.Feed) bool { return f.Name == l.Feed })
	if i < 0 {
		return nil, "The live section names a feed that the detector does not pair. " + liveSetup, nil
	}
	_, _, win, err := w.liveOpenWindow(ctx, w.feeds[i], now)
	if err != nil {
		return nil, "", err
	}
	return &followedView{Name: l.Name(), Operation: l.Operation, Window: win, Chart: newMiniChart(win)}, "", nil
}

// The box of the overview's chart, in SVG units. The page shows it at
// about this width, so its text keeps its size.
const (
	miniWidth  = 360
	miniHeight = 134
	miniTop    = 28
	miniBase   = 110
)

// round1 rounds an SVG coordinate to a tenth, so the markup stays short.
func round1(v float64) float64 { return math.Round(v*10) / 10 }

// newMiniChart lays out the bars of a window as the live chart does: the
// earlier periods and the window itself, with the usual count and the
// surge threshold as lines. The scale reaches at least the threshold.
func newMiniChart(win *LiveWindow) miniChart {
	c := miniChart{Width: miniWidth, Height: miniHeight, Base: miniBase}
	top := max(win.Baseline.Threshold, 1)
	for _, b := range win.Bars {
		top = max(top, b.Successful)
	}
	scale := float64(top) * 1.1
	y := func(v int64) float64 { return round1(float64(miniBase) - float64(miniBase-miniTop)*float64(v)/scale) }
	slot := float64(miniWidth) / float64(len(win.Bars))
	bw := slot * 0.5
	for i, b := range win.Bars {
		center := slot * (float64(i) + 0.5)
		bar := miniBar{Center: center, X: center - bw/2, W: bw, Time: b.Label, Class: "ordinary"}
		last := i == len(win.Bars)-1
		switch {
		case last:
			bar.Class = "now"
		case !b.Observed:
			bar.Class = "missing"
		case !b.Ordinary:
			bar.Class = "other"
		}
		if b.Observed || last {
			bar.Y, bar.Value = y(b.Successful), cases.Thousands(b.Successful)
		} else {
			bar.Y, bar.Value = (miniTop+miniBase)/2, "-"
		}
		bar.H = round1(max(float64(miniBase)-bar.Y, 1))
		bar.X, bar.W, bar.Center = round1(bar.X), round1(bar.W), round1(bar.Center)
		c.Bars = append(c.Bars, bar)
	}
	c.Threshold = y(win.Baseline.Threshold)
	if u := win.Baseline.Usual; u != nil {
		uy := y(*u)
		c.Usual = &uy
	}
	c.Label = fmt.Sprintf("Successful requests in this window and in the same window of the %d earlier periods", inquiry.PriorDays)
	return c
}
