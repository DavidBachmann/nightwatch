package evidence

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
)

// callOrigin says which step of an investigator job asked for a tool call.
// The investigator sends it; only the operator projection shows it.
type callOrigin struct {
	Turn      int    `json:"turn"`
	Initiator string `json:"initiator"`
	Need      string `json:"need"`
	Prompt    string `json:"prompt"`
}

// The limits and values of a call origin.
const (
	maxOriginTurn     = 16
	initiatorModel    = "model"
	initiatorFallback = "fallback"
	needRequired      = "required"
	needPrescribed    = "prescribed"
	needOptional      = "optional"
)

var promptVersionPattern = regexp.MustCompile(`^[a-z]+\.v[0-9]{1,3}$`)

// valid reports whether the origin keeps every rule. A model call comes
// from a model turn. A fallback call comes from no turn, and the
// deterministic report calls only the tools it needs.
func (o callOrigin) valid() bool {
	if o.Turn < 0 || o.Turn > maxOriginTurn || !promptVersionPattern.MatchString(o.Prompt) {
		return false
	}
	switch o.Need {
	case needRequired, needPrescribed, needOptional:
	default:
		return false
	}
	switch o.Initiator {
	case initiatorModel:
		return o.Turn >= 1
	case initiatorFallback:
		return o.Turn == 0 && o.Need == needRequired
	}
	return false
}

// originColumn returns the stored form of an origin: JSON text, or NULL
// for a row without one.
func originColumn(o *callOrigin) (any, error) {
	if o == nil {
		return nil, nil
	}
	b, err := json.Marshal(o)
	if err != nil {
		return nil, fmt.Errorf("encode origin: %w", err)
	}
	return string(b), nil
}

// parseOrigin reads a stored origin. NULL reads as nil.
func parseOrigin(ns sql.NullString) (*callOrigin, error) {
	if !ns.Valid {
		return nil, nil
	}
	var o callOrigin
	if err := json.Unmarshal([]byte(ns.String), &o); err != nil {
		return nil, fmt.Errorf("stored origin: %w", err)
	}
	return &o, nil
}
