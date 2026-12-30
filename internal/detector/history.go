package detector

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// MaxHistoryObservations bounds one history import, so that one import
// stays well inside the detector's memory. Split a larger export by date.
const MaxHistoryObservations = 100_000

// maxHistoryBody bounds the body of one history import.
const maxHistoryBody = 48 << 20

// HistoryUpload is the body of POST /v1/feeds/{name}/history: the approved
// observations that nightwatch history import read from a log export on
// the operator's computer, with the feed's own mapping. The export itself
// never leaves that computer.
type HistoryUpload struct {
	// Binding is the digest of the mapping and the binding that read the
	// export. It must equal the paired feed's.
	Binding string `json:"binding"`
	// Lines is the export's line count.
	Lines        int                  `json:"lines"`
	Observations []HistoryObservation `json:"observations"`
}

// HistoryObservation holds only the fields of an observation that the
// mapping approved. The detector sets the source, the service and the
// environment from the paired feed.
type HistoryObservation struct {
	Time            time.Time `json:"time"`
	Arrived         time.Time `json:"arrived,omitzero"`
	RequestID       string    `json:"request_id,omitempty"`
	IDScope         string    `json:"id_scope,omitempty"`
	Operation       string    `json:"operation"`
	Status          int       `json:"status"`
	UnapprovedRoute bool      `json:"unapproved_route,omitempty"`
	Region          string    `json:"region,omitempty"`
	Instance        string    `json:"instance,omitempty"`
	CredentialRef   string    `json:"credential_ref,omitempty"`
	IntegrationRef  string    `json:"integration_ref,omitempty"`
	TenantRef       string    `json:"tenant_ref,omitempty"`
	Rows            *int      `json:"rows,omitempty"`
	// RecordRefs is null when the source does not record refs, and an empty
	// list when the response held none.
	RecordRefs []string `json:"record_refs"`
}

// NewHistoryObservation copies the approved fields of o.
func NewHistoryObservation(o observe.Observation) HistoryObservation {
	return HistoryObservation{
		Time: o.Time, Arrived: o.Arrived, RequestID: o.RequestID, IDScope: o.IDScope, Operation: o.Operation,
		Status: o.Status, UnapprovedRoute: o.UnapprovedRoute, Region: o.Region, Instance: o.Instance,
		CredentialRef: o.CredentialRef, IntegrationRef: o.IntegrationRef, TenantRef: o.TenantRef, Rows: o.Rows,
		RecordRefs: o.RecordRefs,
	}
}

// HistoryResponse answers POST /v1/feeds/{name}/history. The times are
// completion times.
type HistoryResponse struct {
	Feed string `json:"feed"`
	// ImportID is 0 when the import stored nothing.
	ImportID   int64 `json:"import_id"`
	Lines      int   `json:"lines"`
	Accepted   int   `json:"accepted"`
	Stored     int   `json:"stored"`
	Duplicates int   `json:"duplicates"`
	Conflicts  int   `json:"conflicts"`
	// Skipped counts the observations at or after Cutoff, which the live
	// feed covers.
	Skipped int       `json:"skipped"`
	Cutoff  time.Time `json:"cutoff"`
	// Unapproved counts the accepted observations on a route outside the
	// feed's approved routes.
	Unapproved int `json:"unapproved_routes"`
	// Spans counts the stretches of the import that the baseline counts
	// as observed.
	Spans int        `json:"spans"`
	First *time.Time `json:"first"`
	Last  *time.Time `json:"last"`
}

// handleImportHistory stores approved observations as the feed's history.
// It checks each one against the feed's binding again, so a client cannot
// store a route or a field that the owner did not approve. History counts
// for baselines only: it never opens a case, matches a watch or verifies
// the feed.
func (w *Detector) handleImportHistory(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	i := slices.IndexFunc(w.feeds, func(f config.Feed) bool { return f.Name == name })
	if i < 0 {
		writeError(rw, http.StatusNotFound, "no paired feed has this name")
		return
	}
	f := w.feeds[i]
	actor, ok := checkActor(rw, r.URL.Query().Get("actor"))
	if !ok {
		return
	}
	var up HistoryUpload
	err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, maxHistoryBody)).Decode(&up)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		writeError(rw, http.StatusRequestEntityTooLarge, fmt.Sprintf("the import exceeds %d MiB; split the export by date", maxHistoryBody>>20))
		return
	case err != nil:
		writeError(rw, http.StatusBadRequest, "the body must be a JSON history import")
		return
	case len(up.Observations) > MaxHistoryObservations:
		writeError(rw, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("the import holds more than %d observations; split the export by date", MaxHistoryObservations))
		return
	}
	p, err := w.baselinePairing(r.Context(), f)
	if err != nil {
		w.log.Error("read the feed binding for history", "feed", f.Name, "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the feed's binding could not be read")
		return
	}
	sc := p.whole
	if up.Binding != sc.Bindings[0] {
		writeError(rw, http.StatusConflict,
			"the mapping or the routes differ from the paired feed; read the export with the feed's approved mapping and config")
		return
	}
	bound, err := observe.Bind(f.Mapping, observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes})
	if err != nil {
		w.log.Error("bind the feed mapping for history", "feed", f.Name, "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the feed's mapping could not be bound")
		return
	}
	obs := make([]observe.Observation, 0, len(up.Observations))
	unapproved := 0
	routes := observe.NewApprovedRoutes(bound.AllowedRoutes)
	for n, h := range up.Observations {
		o, err := historyObservation(h, f, bound, routes)
		if err != nil {
			writeError(rw, http.StatusUnprocessableEntity, fmt.Sprintf("observation %d: %v", n+1, err))
			return
		}
		if o.UnapprovedRoute {
			unapproved++
		}
		obs = append(obs, o)
	}
	up.Observations = nil
	hi, err := w.store.ImportHistory(r.Context(), cases.HistoryRequest{
		Scope: sc, Observations: obs, Lines: up.Lines, Hole: w.baseline.window, Actor: actor,
	}, w.clock.Now())
	var overlap *cases.HistoryOverlapError
	switch {
	case errors.As(err, &overlap):
		writeError(rw, http.StatusConflict, overlap.Error())
		return
	case err != nil:
		w.log.Error("import history", "feed", f.Name, "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the history was not stored")
		return
	}
	w.log.Info("history imported", "feed", f.Name, "actor", actor, "stored", hi.Stored, "duplicates", hi.Duplicates,
		"conflicts", hi.Conflicts, "skipped", hi.Skipped, "spans", hi.Spans)
	writeJSON(rw, http.StatusCreated, HistoryResponse{
		Feed: f.Name, ImportID: hi.ID, Lines: up.Lines, Accepted: len(obs), Stored: hi.Stored,
		Duplicates: hi.Duplicates, Conflicts: hi.Conflicts, Skipped: hi.Skipped, Cutoff: hi.Cutoff,
		Unapproved: unapproved, Spans: hi.Spans, First: optionalTime(hi.First), Last: optionalTime(hi.Last),
	})
}

// historyObservation checks h against the feed's bound mapping, as the
// live decoder would, and fills the fields that the feed sets. An
// unapproved route must be one that the live decoder stores: a route that
// routes.NewRoute returns unchanged.
func historyObservation(h HistoryObservation, f config.Feed, bound observe.Mapping, routes observe.ApprovedRoutes) (observe.Observation, error) {
	if h.Time.IsZero() {
		return observe.Observation{}, errors.New("the completion time is missing")
	}
	if !observe.ValidOperation(h.Operation) {
		return observe.Observation{}, errors.New("the operation is not a method and a route template")
	}
	_, route, _ := strings.Cut(h.Operation, " ")
	approved := slices.Contains(bound.AllowedRoutes, route)
	stored := func() bool {
		s, ok := routes.NewRoute(route)
		return ok && s == route
	}
	switch {
	case approved && h.UnapprovedRoute:
		return observe.Observation{}, errors.New("the route is approved but marked as unapproved")
	case !approved && !h.UnapprovedRoute:
		return observe.Observation{}, errors.New("the route is not one that the owner approved")
	case !approved && (!f.DetectNewRoutes || bound.Fields.RawURL != "" || !stored()):
		return observe.Observation{}, errors.New("the feed stores no completion on this route")
	}
	outcome, ok := observe.OutcomeOf(h.Status)
	if !ok {
		return observe.Observation{}, errors.New("the status is not 2xx, 4xx or 5xx")
	}
	if h.RequestID == "" && h.IDScope == "" {
		return observe.Observation{}, errors.New("the observation has neither a request ID nor an ID scope")
	}
	for _, ref := range []string{h.RequestID, h.IDScope, h.Region, h.Instance, h.CredentialRef, h.IntegrationRef, h.TenantRef} {
		if ref != "" && !observe.ValidRef(ref) {
			return observe.Observation{}, errors.New("a ref holds characters that refs never hold")
		}
	}
	if h.Rows != nil && *h.Rows < 0 {
		return observe.Observation{}, errors.New("the row count is negative")
	}
	if len(h.RecordRefs) > maxHistoryRecordRefs || slices.ContainsFunc(h.RecordRefs, func(s string) bool { return !observe.ValidRef(s) }) {
		return observe.Observation{}, errors.New("the record refs are not valid refs")
	}
	return observe.Observation{
		Source: bound.Source, Service: f.FlyApp, Environment: f.Environment, Time: h.Time.UTC(), Arrived: h.Arrived.UTC(),
		RequestID: h.RequestID, IDScope: h.IDScope, Operation: h.Operation, Status: h.Status, Outcome: outcome,
		UnapprovedRoute: h.UnapprovedRoute, Region: h.Region, Instance: h.Instance, CredentialRef: h.CredentialRef,
		IntegrationRef: h.IntegrationRef, TenantRef: h.TenantRef, Rows: h.Rows, RecordRefs: h.RecordRefs,
	}, nil
}

// maxHistoryRecordRefs matches the reader's limit on record refs.
const maxHistoryRecordRefs = 10000
