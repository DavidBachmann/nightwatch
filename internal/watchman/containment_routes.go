package watchman

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/cases"
)

// ContainmentResponse answers an approval or a cancellation of a case's
// containment action. Kind is revoke_credential, invalidate_session or
// reset_account, and CredentialRef is the target: the credential ref, the
// session ref or the account ref.
type ContainmentResponse struct {
	CaseID        string     `json:"case_id"`
	State         string     `json:"state"`
	Kind          string     `json:"kind"`
	CredentialRef string     `json:"credential_ref"`
	App           string     `json:"app"`
	ApprovalID    string     `json:"approval_id,omitempty"`
	ApprovedBy    string     `json:"approved_by,omitempty"`
	ApprovedAt    *time.Time `json:"approved_at,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	CaseVersion   int        `json:"case_version,omitempty"`
	CancelledBy   string     `json:"cancelled_by,omitempty"`
}

func containmentResponse(c cases.Containment) ContainmentResponse {
	r := ContainmentResponse{CaseID: cases.CaseID(c.IncidentID), State: string(c.State), Kind: c.Kind, CredentialRef: c.CredentialRef,
		App: c.App, CancelledBy: c.CancelledBy}
	if c.State == cases.ContainmentApproved {
		r.ApprovalID, r.ApprovedBy, r.CaseVersion = c.ApprovalID, c.ApprovedBy, c.CaseVersion
		approved, expires := c.ApprovedAt, c.ExpiresAt
		r.ApprovedAt, r.ExpiresAt = &approved, &expires
	}
	return r
}

type containmentRequest struct {
	Actor string `json:"actor"`
	// CredentialRef is the target that the caller reviewed: the credential
	// ref, or the session ref. The approval fails when the case's proposal
	// names another one.
	CredentialRef string `json:"credential_ref"`
}

// containmentProblem maps an error of a containment action to a status and
// a fixed text. ok is false for an error that only the log may show.
func containmentProblem(err error) (status int, text string, ok bool) {
	switch {
	case errors.Is(err, cases.ErrNotFound):
		return http.StatusNotFound, "no such incident", true
	case errors.Is(err, cases.ErrResolved):
		return http.StatusConflict, "the case is already resolved", true
	case errors.Is(err, cases.ErrContainmentState):
		return http.StatusConflict, "no containment action waits for this on the case", true
	case errors.Is(err, cases.ErrTargetChanged):
		return http.StatusConflict, "the target is not the one that the case proposes", true
	case errors.Is(err, errContainmentOff):
		return http.StatusConflict, "containment is off in the detector config", true
	}
	return http.StatusServiceUnavailable, "the action could not be stored", false
}

func (w *Watchman) handleContainmentAPI(approve bool) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		id, ok := incidentID(r)
		if !ok {
			writeError(rw, http.StatusNotFound, "no such incident")
			return
		}
		var req containmentRequest
		if !readBody(rw, r, &req, "the body must be a JSON object with actor and credential_ref") {
			return
		}
		if req.Actor, ok = checkActor(rw, req.Actor); !ok {
			return
		}
		var (
			c   cases.Containment
			err error
		)
		if approve {
			if req.CredentialRef == "" {
				writeError(rw, http.StatusUnprocessableEntity, "credential_ref must name the target that you reviewed")
				return
			}
			c, err = w.approveContainment(r.Context(), id, req.Actor, req.CredentialRef)
		} else {
			c, err = w.cancelContainment(r.Context(), id, req.Actor)
		}
		if err != nil {
			status, text, known := containmentProblem(err)
			if !known {
				w.log.Error("containment action", "case_id", cases.CaseID(id), "err", err)
			}
			writeError(rw, status, text)
			return
		}
		writeJSON(rw, http.StatusOK, containmentResponse(c))
	}
}

// The outcomes that a page confirms after a containment form.
const (
	doneContainmentApproved  = "containment-approved"
	doneSessionApproved      = "containment-session-approved"
	doneAccountApproved      = "containment-account-approved"
	doneContainmentCancelled = "containment-cancelled"
)

// handleContainmentForm approves or cancels from the case page or the
// live view. The approval form carries the target that the page showed.
// A form from the live view returns there.
func (w *Watchman) handleContainmentForm(approve bool) pageHandler {
	return func(rw http.ResponseWriter, r *http.Request, s *session) {
		id, ok := incidentID(r)
		if !ok {
			w.writeCaseMissing(rw, s, r.PathValue("id"))
			return
		}
		var err error
		done := doneContainmentCancelled
		if approve {
			var c cases.Containment
			c, err = w.approveContainment(r.Context(), id, webActor, r.PostFormValue("credential_ref"))
			done = doneContainmentApproved
			switch c.Kind {
			case actionsig.KindInvalidateSession:
				done = doneSessionApproved
			case actionsig.KindResetAccount:
				done = doneAccountApproved
			}
		} else {
			_, err = w.cancelContainment(r.Context(), id, webActor)
		}
		if err == nil && r.PostFormValue("return") == "live" {
			http.Redirect(rw, r, "/live", http.StatusSeeOther)
			return
		}
		if err == nil {
			http.Redirect(rw, r, "/cases/"+cases.CaseID(id)+"?done="+done, http.StatusSeeOther)
			return
		}
		status, _, known := containmentProblem(err)
		if !known {
			w.log.Error("containment action", "case_id", cases.CaseID(id), "err", err)
		}
		if errors.Is(err, cases.ErrNotFound) {
			w.writeCaseMissing(rw, s, cases.CaseID(id))
			return
		}
		w.writeCaseForm(rw, r, s, id, status, casePage{Problem: containmentFormProblem(err)})
	}
}

// containmentFormProblem is the case page's sentence for a refused form.
func containmentFormProblem(err error) string {
	switch {
	case errors.Is(err, cases.ErrResolved):
		return "The case is already resolved. Nothing changed."
	case errors.Is(err, cases.ErrContainmentState):
		return "The containment review is no longer open. Nothing changed."
	case errors.Is(err, cases.ErrTargetChanged):
		return "The target changed since the page loaded. Nothing changed. Review the card again."
	case errors.Is(err, errContainmentOff):
		return "Containment is off in the detector config. Nothing changed."
	}
	return "Nightwatch could not store the action. Try again."
}

// ApproveContainment approves the case's proposed action on credential,
// the target that the caller reviewed: a credential ref, or a session ref.
func (c *OperatorClient) ApproveContainment(ctx context.Context, caseID, actor, credential string) (ContainmentResponse, error) {
	var out ContainmentResponse
	return out, c.containmentAction(ctx, caseID, "approval", containmentRequest{Actor: actor, CredentialRef: credential}, &out)
}

// CancelContainment withdraws the case's containment action.
func (c *OperatorClient) CancelContainment(ctx context.Context, caseID, actor string) (ContainmentResponse, error) {
	var out ContainmentResponse
	return out, c.containmentAction(ctx, caseID, "cancellation", containmentRequest{Actor: actor}, &out)
}

func (c *OperatorClient) containmentAction(ctx context.Context, caseID, route string, req containmentRequest, out any) error {
	if !caseIDPath.MatchString(caseID) {
		return errors.New("case ID must look like NW-42")
	}
	return c.doJSON(ctx, http.MethodPost, "/v1/incidents/"+caseID+"/containment/"+route, req, out)
}
