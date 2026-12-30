package notifier

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	routeRecipientsCheck = "/v1/recipients/check"
	maxCheckBody         = 1 << 10
	// recipientKeyFile in Config.StateDir holds the key of the recipient
	// versions.
	recipientKeyFile = "recipient-key"
	recipientKeySize = 32
	// recipientVersionBytes is the length of a recipient version before hex
	// encoding. 128 bits make a chance collision negligible, and without the
	// key nobody can compute a version.
	recipientVersionBytes = 16
	// The refusals of an approval. The detector holds the page and asks the
	// operator for a new test page.
	codeRecipientsChanged  = "recipients_changed"
	codeRouteNotConfigured = "route_not_configured"
)

// approval is the route and recipient version that a page names: the ones
// that the receipt of the watch's accepted test page reported.
type approval struct {
	Route            string `json:"route"`
	RecipientVersion string `json:"recipient_version"`
}

// loadRecipientKey reads the recipient key from the state directory, or
// creates it on the first start. The key never leaves the Sprite, so a
// recipient version tells the detector when recipients change but not who they
// are. A lost key changes every version, so every watch then needs a new
// test page before it pages.
func loadRecipientKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, recipientKeyFile)
	key, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		key = make([]byte, recipientKeySize)
		rand.Read(key)
		if err := replaceFile(path, key); err != nil {
			return nil, fmt.Errorf("write recipient key: %w", err)
		}
		return key, nil
	case err != nil:
		return nil, fmt.Errorf("read recipient key: %w", err)
	case len(key) != recipientKeySize:
		return nil, fmt.Errorf("recipient key %s holds %d bytes, not %d; delete it to make a new one, "+
			"and then send a new test page for every enabled watch", path, len(key), recipientKeySize)
	}
	return key, nil
}

// recipientVersions returns the recipient version of each configured route.
// A route is a provider section. Its version covers the fields that decide
// who receives a page: the connector, which names the account, and the
// Slack channel or the Resend recipient list. The order of the list, the
// display names, the sender and the primary route do not count.
func recipientVersions(cfg Config, key []byte) map[string]string {
	type recipients struct {
		Route     string   `json:"route"`
		Connector string   `json:"connector"`
		Channel   string   `json:"channel,omitempty"`
		To        []string `json:"to,omitempty"`
	}
	var routes []recipients
	if s := cfg.Slack; s != nil {
		routes = append(routes, recipients{Route: ProviderSlack, Connector: s.Connector, Channel: s.ChannelID})
	}
	if r := cfg.Resend; r != nil {
		to := make([]string, 0, len(r.To))
		for _, raw := range r.To {
			// validate parsed every address, so ParseAddress cannot fail here.
			if a, err := mail.ParseAddress(raw); err == nil {
				to = append(to, strings.ToLower(a.Address))
			}
		}
		slices.Sort(to)
		routes = append(routes, recipients{Route: ProviderResend, Connector: r.Connector, To: to})
	}
	out := map[string]string{}
	for _, r := range routes {
		b, _ := json.Marshal(r)
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("nightwatch recipient version 1\n"))
		mac.Write(b)
		out[r.Route] = hex.EncodeToString(mac.Sum(nil)[:recipientVersionBytes])
	}
	return out
}

// validRecipientVersion accepts the lower-case hex form of a version.
func validRecipientVersion(v string) bool {
	if len(v) != 2*recipientVersionBytes {
		return false
	}
	for _, c := range []byte(v) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// approvalFormat returns a fixed code for an approval that is malformed, or
// "". A page without route and version names no approval.
func approvalFormat(a approval) string {
	switch {
	case a.Route == "" && a.RecipientVersion == "":
		return ""
	case a.Route != ProviderSlack && a.Route != ProviderResend:
		return "invalid_route"
	case !validRecipientVersion(a.RecipientVersion):
		return "invalid_recipient_version"
	}
	return ""
}

// approvalProblem returns codeRouteNotConfigured or codeRecipientsChanged
// when a well-formed approval no longer matches the configured recipients,
// or "".
func (s *service) approvalProblem(a approval) string {
	current, ok := s.versions[a.Route]
	switch {
	case !ok:
		return codeRouteNotConfigured
	case !hmac.Equal([]byte(current), []byte(a.RecipientVersion)):
		return codeRecipientsChanged
	}
	return ""
}

// providerKey returns the Idempotency-Key for the provider call. A message
// under an approval gets its own key per recipient version. Resend keeps a
// key for 24 hours and refuses it with other recipients, so a message that
// a new approval released would otherwise fail if an earlier attempt
// reached Resend. ok is false when the key passes the length limit.
func providerKey(key string, a *approval) (string, bool) {
	if a == nil {
		return key, true
	}
	k := key + "/" + a.RecipientVersion
	return k, len(k) <= maxIdempotencyKey
}

// checkResponse answers a check whose approval is current.
type checkResponse struct {
	Status           string `json:"status"`
	Route            string `json:"route"`
	RecipientVersion string `json:"recipient_version"`
}

// handleRecipientsCheck tells the detector whether an approval is current, so an
// operator learns before enabling a watch that its test page reached other
// recipients. The answer holds no recipient.
func (s *service) handleRecipientsCheck(w http.ResponseWriter, r *http.Request) {
	if !s.precheck(w, r, routeRecipientsCheck) {
		return
	}
	body, ok := s.readBody(w, r, routeRecipientsCheck, maxCheckBody)
	if !ok {
		return
	}
	if !s.authenticate(w, r, routeRecipientsCheck, body) {
		return
	}
	var a approval
	if err := json.Unmarshal(body, &a); err != nil {
		s.reject(w, routeRecipientsCheck, http.StatusBadRequest, "invalid_json")
		return
	}
	if a.Route == "" && a.RecipientVersion == "" {
		s.reject(w, routeRecipientsCheck, http.StatusUnprocessableEntity, "invalid_route")
		return
	}
	if code := approvalFormat(a); code != "" {
		s.reject(w, routeRecipientsCheck, http.StatusUnprocessableEntity, code)
		return
	}
	if code := s.approvalProblem(a); code != "" {
		s.log.Info("approval is not current", "route", routeRecipientsCheck, "approved_route", a.Route, "error_code", code)
		writeJSON(w, http.StatusConflict, rejectedResponse{Status: "rejected", Provider: a.Route, ErrorCode: code})
		return
	}
	writeJSON(w, http.StatusOK, checkResponse{Status: "current", Route: a.Route, RecipientVersion: a.RecipientVersion})
}
