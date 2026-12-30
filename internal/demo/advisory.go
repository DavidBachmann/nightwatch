package demo

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

// The curated demo advisory. Northwind Analytics and Analytics Connect are
// fictional. The evidence service replaces an advisory with the same ref, so
// the demo can reload it with new times before each run.
const (
	advisoryRef         = "NWA-2026-0001"
	advisoryProvider    = "Northwind Analytics"
	advisoryProduct     = "Analytics Connect"
	advisoryIntegration = "analytics-sync"
	advisoryTitle       = "Investigating unauthorized API access to Analytics Connect (fictional)"
	defaultAdvisorySpan = 30 * time.Minute
)

// AdvisoryOptions configures the advisory post.
type AdvisoryOptions struct {
	// EvidenceURL is the base URL of the evidence service.
	EvidenceURL string
	// Token is the detector's bearer token for the evidence service.
	Token string
	// From and To bound the incident window. A zero From is 30 minutes
	// before now, and a zero To is 30 minutes after now.
	From time.Time
	To   time.Time
}

type advisoryJSON struct {
	AdvisoryRef     string    `json:"advisory_ref"`
	Provider        string    `json:"provider"`
	Product         string    `json:"product"`
	IntegrationRefs []string  `json:"integration_refs"`
	WindowStart     time.Time `json:"window_start"`
	WindowEnd       time.Time `json:"window_end"`
	IssuedAt        time.Time `json:"issued_at"`
	Title           string    `json:"title"`
	Body            string    `json:"body"`
}

// PostAdvisory posts the curated advisory to the evidence service. It
// returns the service's status: "accepted" or "replaced".
func PostAdvisory(ctx context.Context, opts AdvisoryOptions) (string, error) {
	return postAdvisory(ctx, &http.Client{Timeout: 30 * time.Second}, clock.System{}, opts)
}

func postAdvisory(ctx context.Context, client *http.Client, clk clockReader, opts AdvisoryOptions) (string, error) {
	if err := checkBaseURL(opts.EvidenceURL); err != nil {
		return "", fmt.Errorf("evidence URL %w", err)
	}
	if opts.Token == "" {
		return "", errors.New("the detector token is empty")
	}
	a := buildAdvisory(clk.Now().UTC(), opts.From, opts.To)
	if !a.WindowEnd.After(a.WindowStart) {
		return "", errors.New("the advisory window must end after it starts")
	}
	var out struct {
		Status string `json:"status"`
	}
	url := strings.TrimSuffix(opts.EvidenceURL, "/") + "/v1/advisories"
	if err := postJSON(ctx, client, url, opts.Token, a, &out); err != nil {
		return "", fmt.Errorf("post advisory: %w", err)
	}
	return out.Status, nil
}

func buildAdvisory(now, from, to time.Time) advisoryJSON {
	if from.IsZero() {
		from = now.Add(-defaultAdvisorySpan)
	}
	if to.IsZero() {
		to = now.Add(defaultAdvisorySpan)
	}
	from, to = from.UTC(), to.UTC()
	body := fmt.Sprintf(`This advisory is fictional. It exists only for the Nightwatch demo. Northwind Analytics and Analytics Connect are not real.

Northwind Analytics is investigating unauthorized API access to Analytics Connect. Between %s and %s UTC, an unknown party may have used valid integration credentials to read customer datasets.

We have not yet confirmed which customers are affected. Review recent Analytics Connect activity, and prepare to rotate integration credentials. We will update this notice when we know more.`,
		from.Format("2006-01-02 15:04"), to.Format("2006-01-02 15:04"))
	return advisoryJSON{
		AdvisoryRef:     advisoryRef,
		Provider:        advisoryProvider,
		Product:         advisoryProduct,
		IntegrationRefs: []string{advisoryIntegration},
		WindowStart:     from,
		WindowEnd:       to,
		IssuedAt:        now,
		Title:           advisoryTitle,
		Body:            body,
	}
}
