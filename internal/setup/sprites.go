package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

// The Sprites API and the version header that its routes need, except the
// Fly private network route.
const (
	SpritesAPI        = "https://api.sprites.dev/v1"
	SpritesAPIVersion = "2026-12-01"
	spritesTimeout    = 30 * time.Second
	maxSpritesBody    = 8 << 20
)

// Sprites calls the Sprites API with the operator's organization token.
type Sprites interface {
	// Sprite returns the Sprite, and false when it does not exist.
	Sprite(ctx context.Context, name string) (Sprite, bool, error)
	CreateSprite(ctx context.Context, name string, labels []string) (Sprite, error)
	AddLabels(ctx context.Context, name string, labels []string) error
	CreateToken(ctx context.Context, req TokenRequest) (Token, error)
	Connections(ctx context.Context) (ConnectionList, error)
	// CreateFlyConnection returns the new connection's ID.
	CreateFlyConnection(ctx context.Context, req FlyConnectionRequest) (string, error)
	// SaveCustomConnection creates a Custom API connector, or updates the
	// one of the same name.
	SaveCustomConnection(ctx context.Context, c CustomConnection) error
	// SetConnectionLabels replaces a connection's access policy with one
	// that names only labels.
	SetConnectionLabels(ctx context.Context, id string, labels []string) error
	// SetFlyDestinations replaces the destinations of the Fly private
	// network connection, with a new Fly token. It keeps the connection's
	// WireGuard peer and its access policy.
	SetFlyDestinations(ctx context.Context, id, token string, dests []Destination) error
	// EgressPolicy returns the rules of a Sprite's egress policy. No rules
	// means that the Sprite may reach any public host.
	EgressPolicy(ctx context.Context, sprite string) ([]doctor.EgressRule, error)
	// SetEgressPolicy replaces the rules of a Sprite's egress policy.
	SetEgressPolicy(ctx context.Context, sprite string, rules []doctor.EgressRule) error
}

// Sprite is the part of a Sprite that setup reads.
type Sprite struct {
	Name        string      `json:"name"`
	URL         string      `json:"url"`
	Labels      []string    `json:"labels"`
	URLSettings urlSettings `json:"url_settings"`
	// Status is cold, warm, running, suspended, deleting or error.
	Status string `json:"status"`
}

type urlSettings struct {
	Auth     string                     `json:"auth"`
	Services map[string]json.RawMessage `json:"services"`
}

// Private reports whether every caller of the Sprite's URL must log in.
// Setup refuses a Sprite with a public URL, because then anyone could wake
// it.
func (s Sprite) Private() bool {
	if s.URLSettings.Auth != "sprite" {
		return false
	}
	for _, raw := range s.URLSettings.Services {
		var svc struct {
			Auth string `json:"auth"`
		}
		if json.Unmarshal(raw, &svc) != nil || (svc.Auth != "" && svc.Auth != "sprite") {
			return false
		}
	}
	return true
}

// TokenRequest mints a scoped token for the detector.
type TokenRequest struct {
	Description string              `json:"description"`
	TTL         int                 `json:"ttl"`
	Sprites     map[string][]string `json:"sprites"`
	Services    map[string][]int    `json:"services"`
}

// Token is a minted Sprites token. Value is the secret.
type Token struct {
	ID        string
	Value     string
	ExpiresAt string
}

// String keeps the secret out of formatted output.
func (t Token) String() string   { return "Sprites token " + t.ID }
func (t Token) GoString() string { return t.String() }

// FlyConnectionRequest creates the Fly private network connection. Token is
// a Fly organization token, a secret. Admin is a second destination, the
// demo app's admin port, with containment.
type FlyConnectionRequest struct {
	Token  string
	Labels []string
	Host   string
	Port   int
	Admin  *Destination
}

// Destination is one host and port that the Fly connection reaches.
type Destination struct {
	Host string
	Port int
}

func (r FlyConnectionRequest) destinations() []Destination {
	out := []Destination{{r.Host, r.Port}}
	if r.Admin != nil {
		out = append(out, *r.Admin)
	}
	return out
}

func destinationsJSON(dests []Destination) []map[string]any {
	out := make([]map[string]any, 0, len(dests))
	for _, d := range dests {
		out = append(out, map[string]any{"host": d.Host, "ports": []int{d.Port}})
	}
	return out
}

func (r FlyConnectionRequest) String() string {
	return fmt.Sprintf("Fly private network connection for labels %v to %v", r.Labels, r.destinations())
}
func (r FlyConnectionRequest) GoString() string { return r.String() }

// ConnectionList is the organization's connector list.
type ConnectionList struct {
	Connections []Connection
	// PagingField names a paging field in the response, if any. Setup
	// cannot be sure it saw every connection when the list has pages.
	PagingField string
}

// policy returns the access policy of the connection with this ID.
func (l ConnectionList) policy(id string) *AccessPolicy {
	for _, c := range l.Connections {
		if c.ID == id {
			return c.AccessPolicy
		}
	}
	return nil
}

// Connection is one connector. HasProvider is false when the provider
// field is missing or null.
type Connection struct {
	ID          string
	Provider    string
	HasProvider bool
	// Names are the names under which a lookup may find the connector.
	Names        []string
	AccessPolicy *AccessPolicy
	SpriteCount  *int
}

// AccessPolicy says which Sprites may use a connector.
type AccessPolicy struct {
	AllowAll     bool     `json:"allow_all,omitempty"`
	NamePrefix   string   `json:"name_prefix,omitempty"`
	SpriteLabels []string `json:"sprite_labels,omitempty"`
}

func (p *AccessPolicy) String() string {
	if p == nil {
		return "none (no Sprite may use it)"
	}
	b, _ := json.Marshal(p)
	return string(b)
}

// onlyLabel reports whether the policy names the label and nothing else.
func (p *AccessPolicy) onlyLabel(label string) bool {
	return p != nil && !p.AllowAll && p.NamePrefix == "" && slices.Equal(p.SpriteLabels, []string{label})
}

// admits reports whether a Sprite with this name and these labels may use
// the connector. A policy needs its prefix and all its labels to match.
func (p *AccessPolicy) admits(name string, labels []string) bool {
	switch {
	case p == nil:
		return false
	case p.AllowAll:
		return true
	case p.NamePrefix == "" && len(p.SpriteLabels) == 0:
		return false
	case p.NamePrefix != "" && !strings.HasPrefix(name, p.NamePrefix):
		return false
	}
	for _, l := range p.SpriteLabels {
		if !slices.Contains(labels, l) {
			return false
		}
	}
	return true
}

// APIError is an answer outside 2xx. It carries the status and, when the
// body names one, a short error code, never the body itself.
type APIError struct {
	Method, Path string
	Status       int
	Code         string
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("%s %s answered HTTP %d", e.Method, e.Path, e.Status)
	if e.Code != "" {
		msg += " (error code " + e.Code + ")"
	}
	return msg
}

var errorCodePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// errorCode returns the code field of an error body when it looks like a
// code and not like prose.
func errorCode(body []byte) string {
	var v map[string]any
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	for _, k := range []string{"code", "error_code", "error"} {
		if s, ok := v[k].(string); ok && errorCodePattern.MatchString(s) {
			return s
		}
	}
	return ""
}

// SpritesClient is the HTTP implementation of Sprites.
type SpritesClient struct {
	HTTP  *http.Client
	Token string
	// Base is the API root. Empty means SpritesAPI.
	Base string
	// Timeout bounds one call. Zero means 30 seconds.
	Timeout time.Duration
}

func (c *SpritesClient) base() string {
	if c.Base != "" {
		return c.Base
	}
	return SpritesAPI
}

func (c *SpritesClient) do(ctx context.Context, method, path string, body any, version bool, out any) error {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = spritesTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base()+path, rd)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if version {
		req.Header.Set("Sprites-Api-Version", SpritesAPIVersion)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSpritesBody+1))
	if err != nil {
		return fmt.Errorf("%s %s: read answer: %w", method, path, err)
	}
	if resp.StatusCode/100 != 2 {
		return &APIError{Method: method, Path: path, Status: resp.StatusCode, Code: errorCode(data)}
	}
	if len(data) > maxSpritesBody {
		return fmt.Errorf("%s %s: the answer exceeds %d bytes", method, path, maxSpritesBody)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s %s: the answer is not the expected JSON", method, path)
		}
	}
	return nil
}

func (c *SpritesClient) Sprite(ctx context.Context, name string) (Sprite, bool, error) {
	var s Sprite
	err := c.do(ctx, http.MethodGet, "/sprites/"+url.PathEscape(name), nil, true, &s)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
		return Sprite{}, false, nil
	}
	if err != nil {
		return Sprite{}, false, err
	}
	return s, true, nil
}

func (c *SpritesClient) CreateSprite(ctx context.Context, name string, labels []string) (Sprite, error) {
	var s Sprite
	body := map[string]any{"name": name, "labels": labels}
	if err := c.do(ctx, http.MethodPost, "/sprites", body, true, &s); err != nil {
		return Sprite{}, err
	}
	return s, nil
}

func (c *SpritesClient) AddLabels(ctx context.Context, name string, labels []string) error {
	return c.do(ctx, http.MethodPut, "/sprites/"+url.PathEscape(name), map[string]any{"add_labels": labels}, true, nil)
}

func (c *SpritesClient) CreateToken(ctx context.Context, req TokenRequest) (Token, error) {
	var out struct {
		ID        string `json:"id"`
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := c.do(ctx, http.MethodPost, "/tokens", req, true, &out); err != nil {
		return Token{}, err
	}
	if out.Token == "" {
		return Token{}, errors.New("POST /tokens answered without a token")
	}
	return Token{ID: out.ID, Value: out.Token, ExpiresAt: out.ExpiresAt}, nil
}

// pagingFields are the keys, without case, dashes or underscores, that
// would mean the connector list has more pages.
var pagingFields = []string{"next", "cursor", "hasmore", "nextpage", "nextcontinuationtoken",
	"nextcursor", "nextpagetoken", "pagetoken", "continuationtoken"}

func (c *SpritesClient) Connections(ctx context.Context) (ConnectionList, error) {
	var top map[string]json.RawMessage
	if err := c.do(ctx, http.MethodGet, "/oauth/connections", nil, true, &top); err != nil {
		return ConnectionList{}, err
	}
	return parseConnections(top)
}

// findPagingField returns the path of the first paging field in obj, such
// as "next" or "meta.next". It looks into nested objects, such as meta,
// links or pagination, up to depth levels, but never into the connections.
func findPagingField(obj map[string]json.RawMessage, prefix string, depth int) string {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		norm := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(k))
		if slices.Contains(pagingFields, norm) && !noMorePages(obj[k]) {
			return prefix + k
		}
	}
	if depth <= 1 {
		return ""
	}
	for _, k := range keys {
		var nested map[string]json.RawMessage
		if k == "connections" || json.Unmarshal(obj[k], &nested) != nil {
			continue
		}
		if f := findPagingField(nested, prefix+k+".", depth-1); f != "" {
			return f
		}
	}
	return ""
}

// noMorePages reports whether a paging field's value says that no page
// follows: null, false, 0, an empty string, an empty list or an empty
// object. Any other value may point to a next page.
func noMorePages(v json.RawMessage) bool {
	switch strings.Join(strings.Fields(string(v)), "") {
	case "null", "false", "0", `""`, "[]", "{}":
		return true
	}
	return false
}

func parseConnections(top map[string]json.RawMessage) (ConnectionList, error) {
	list := ConnectionList{PagingField: findPagingField(top, "", 3)}
	raw, ok := top["connections"]
	if !ok {
		return ConnectionList{}, errors.New("GET /oauth/connections answered without a connections list")
	}
	var conns []struct {
		ID           string          `json:"id"`
		Provider     json.RawMessage `json:"provider"`
		AccessPolicy *AccessPolicy   `json:"access_policy"`
		SpriteCount  *int            `json:"sprite_count"`
		doctor.ConnectionNames
	}
	if err := json.Unmarshal(raw, &conns); err != nil {
		return ConnectionList{}, errors.New("GET /oauth/connections answered with a connections field that is not a list of connections")
	}
	for _, c := range conns {
		conn := Connection{ID: c.ID, AccessPolicy: c.AccessPolicy, SpriteCount: c.SpriteCount}
		if len(c.Provider) > 0 && string(c.Provider) != "null" {
			if err := json.Unmarshal(c.Provider, &conn.Provider); err != nil {
				return ConnectionList{}, fmt.Errorf("GET /oauth/connections: the connection %q has a provider that is not a string, "+
					"so setup cannot tell whether it is a Fly private network connection; check it in the Sprites dashboard",
					printable(c.ID, false))
			}
			conn.HasProvider = true
		}
		conn.Names = c.List(conn.Provider, c.ID)
		list.Connections = append(list.Connections, conn)
	}
	return list, nil
}

// CreateFlyConnection sends no version header: the Fly private network
// route rejects it.
func (c *SpritesClient) CreateFlyConnection(ctx context.Context, r FlyConnectionRequest) (string, error) {
	body := map[string]any{
		"token":         r.Token,
		"access_policy": map[string]any{"sprite_labels": r.Labels},
		"destinations":  destinationsJSON(r.destinations()),
	}
	var out struct {
		ID         string `json:"id"`
		Connection struct {
			ID string `json:"id"`
		} `json:"connection"`
	}
	if err := c.do(ctx, http.MethodPost, "/oauth/connections/fly", body, false, &out); err != nil {
		return "", err
	}
	id := out.Connection.ID
	if id == "" {
		id = out.ID
	}
	if id == "" {
		return "", errors.New("POST /oauth/connections/fly answered without a connection ID")
	}
	return id, nil
}

func (c *SpritesClient) SetConnectionLabels(ctx context.Context, id string, labels []string) error {
	body := map[string]any{"access_policy": map[string]any{"sprite_labels": labels}}
	return c.do(ctx, http.MethodPatch, "/oauth/connections/"+url.PathEscape(id), body, true, nil)
}

// SetFlyDestinations sends no version header: like the create, the Fly
// route of a connection rejects it.
func (c *SpritesClient) SetFlyDestinations(ctx context.Context, id, token string, dests []Destination) error {
	body := map[string]any{"token": token, "destinations": destinationsJSON(dests)}
	return c.do(ctx, http.MethodPut, "/oauth/connections/"+url.PathEscape(id)+"/fly", body, false, nil)
}

func egressPath(sprite string) string {
	return "/sprites/" + url.PathEscape(sprite) + "/policy/network"
}

func (c *SpritesClient) EgressPolicy(ctx context.Context, sprite string) ([]doctor.EgressRule, error) {
	var raw json.RawMessage
	if err := c.do(ctx, http.MethodGet, egressPath(sprite), nil, true, &raw); err != nil {
		return nil, err
	}
	rules, err := doctor.ParseEgressPolicy(raw)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", egressPath(sprite), err)
	}
	return rules, nil
}

func (c *SpritesClient) SetEgressPolicy(ctx context.Context, sprite string, rules []doctor.EgressRule) error {
	return c.do(ctx, http.MethodPost, egressPath(sprite), map[string]any{"rules": rules}, true, nil)
}
