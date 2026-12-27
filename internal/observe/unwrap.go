package observe

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
)

// fieldPath is a mapping path compiled for lookups.
type fieldPath struct {
	path string
	keys []string
	// flat[i] lists the dotted keys that could also supply keys[i:] from the
	// object at depth i, as flat exports write them.
	flat [][]string
}

func compilePath(path string) *fieldPath {
	if path == "" {
		return nil
	}
	keys := strings.Split(path, ".")
	p := &fieldPath{path: path, keys: keys, flat: make([][]string, len(keys))}
	for i := range keys {
		for j := i + 2; j <= len(keys); j++ {
			p.flat[i] = append(p.flat[i], strings.Join(keys[i:j], "."))
		}
	}
	return p
}

type lookupResult int

const (
	found lookupResult = iota
	absent
	ambiguous
)

// lookup reads the path through nested objects. A JSON null counts as
// absent. If a key that holds a dot could also supply the path, the line
// is ambiguous: the reader cannot tell which value the producer meant.
func (p *fieldPath) lookup(obj map[string]any) (any, lookupResult) {
	cur := obj
	for i, key := range p.keys {
		for _, k := range p.flat[i] {
			if _, ok := cur[k]; ok {
				return nil, ambiguous
			}
		}
		v, ok := cur[key]
		if !ok || v == nil {
			return nil, absent
		}
		if i == len(p.keys)-1 {
			return v, found
		}
		next, ok := v.(map[string]any)
		if !ok {
			return nil, absent
		}
		cur = next
	}
	return nil, absent
}

// The Fly envelope fields that the reader may read. No other envelope
// field enters an observation.
var (
	flyAppName     = compilePath("fly.app.name")
	flyAppInstance = compilePath("fly.app.instance")
	flyRegion      = compilePath("fly.region")
)

const (
	envelopeMessage   = "message"
	envelopeTimestamp = "timestamp"
)

// unwrap finds the application's fields in one line. It recognizes three
// shapes and decodes at most one nested JSON string:
//
//   - the application's own line, with no Fly fields;
//   - Fly's NATS envelope, whose "message" holds the application's line as
//     a JSON string;
//   - a Loki export with merged fields, where Fly's fields and the
//     application's fields share the top level.
//
// env is the object that holds the Fly fields, or nil for an application
// line. A Fly line whose message is plain text returns the envelope as app,
// so the completion rule ignores it.
func unwrap(top map[string]any) (app, env map[string]any, f *fault) {
	switch _, res := flyAppName.lookup(top); res {
	case ambiguous:
		return nil, nil, &fault{field: "service", path: flyAppName.path, code: ReasonAmbiguousField}
	case absent:
		return top, nil, nil
	}
	msg, ok := top[envelopeMessage].(string)
	if !ok || !strings.HasPrefix(strings.TrimLeft(msg, " \t\r\n"), "{") {
		return top, top, nil
	}
	inner, code := decodeObject([]byte(msg))
	if code != "" {
		return nil, nil, &fault{path: envelopeMessage, code: code}
	}
	return inner, top, nil
}

// decodeObject decodes data as exactly one JSON object. Numbers stay
// json.Number, so integer checks are exact. It returns a reason code on
// failure. A repeated key makes the line ambiguous, because encoding/json
// would silently keep the last value.
func decodeObject(data []byte) (map[string]any, string) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, ReasonInvalidJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ReasonInvalidJSON
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, ReasonNotObject
	}
	if repeatedKey(data) {
		return nil, ReasonAmbiguousField
	}
	return obj, ""
}

// maxLinearKeys is the object size up to which repeatedKey compares keys in
// a list. Larger objects use a set, so a hostile line cannot cost n^2.
const maxLinearKeys = 32

// repeatedKey reports whether any object in data holds one key twice. data
// must be valid JSON. A string is a key when a colon follows it.
func repeatedKey(data []byte) bool {
	type object struct {
		keys []string
		set  map[string]bool
	}
	var stack []object
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '{', '[':
			stack = append(stack, object{})
		case '}', ']':
			stack = stack[:len(stack)-1]
		case '"':
			start, escaped := i+1, false
			for i++; i < len(data) && data[i] != '"'; i++ {
				if data[i] == '\\' {
					escaped = true
					i++
				}
			}
			end := i
			j := end + 1
			for j < len(data) && (data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r') {
				j++
			}
			if j >= len(data) || data[j] != ':' || len(stack) == 0 {
				continue
			}
			key := string(data[start:end])
			if escaped {
				var decoded string
				if err := json.Unmarshal(data[start-1:end+1], &decoded); err == nil {
					key = decoded
				}
			}
			top := &stack[len(stack)-1]
			if top.set != nil {
				if top.set[key] {
					return true
				}
				top.set[key] = true
				continue
			}
			if slices.Contains(top.keys, key) {
				return true
			}
			top.keys = append(top.keys, key)
			if len(top.keys) > maxLinearKeys {
				top.set = map[string]bool{}
				for _, k := range top.keys {
					top.set[k] = true
				}
			}
		}
	}
	return false
}
