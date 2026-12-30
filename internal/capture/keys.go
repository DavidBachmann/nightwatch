package capture

import (
	"encoding/json"
	"strings"
)

// oldKeys maps the JSON keys that the views had in FormatV1 and FormatV2
// to their keys today. The detector was once named Watchman, and these
// keys kept that name.
var oldKeys = map[string]string{
	"watchman":          "detector",
	"watchman_unknowns": "detector_unknowns",
	"watchman_words":    "detector_words",
}

// CurrentKeys gives a saved answer of a capture the JSON keys of today's
// views, so that a strict decode reads it. format is the capture's format.
// An answer of Format comes back unchanged. In an answer of an older
// format, it renames each object key of oldKeys and keeps every other
// byte, so a value with the same text never changes. A string is a key
// only when a colon follows it, as in valid JSON. The decode after it
// refuses anything else.
func CurrentKeys(format string, body []byte) []byte {
	if format != FormatV1 && format != FormatV2 {
		return body
	}
	var out []byte
	last := 0
	for i := 0; i < len(body); i++ {
		if body[i] != '"' {
			continue
		}
		end := stringEnd(body, i)
		if end < 0 {
			break
		}
		next := end + 1
		for next < len(body) && strings.IndexByte(" \t\r\n", body[next]) >= 0 {
			next++
		}
		if next < len(body) && body[next] == ':' {
			if key, ok := currentKey(body[i : end+1]); ok {
				out = append(append(out, body[last:i]...), key...)
				last = end + 1
			}
		}
		i = end
	}
	if out == nil {
		return body
	}
	return append(out, body[last:]...)
}

// stringEnd returns the index of the quote that ends the JSON string that
// starts at body[start], or -1 when the string does not end.
func stringEnd(body []byte, start int) int {
	for i := start + 1; i < len(body); i++ {
		switch body[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

// currentKey returns the quoted key of today for a quoted old key. It
// compares the key as encoding/json reads it, with its escapes resolved
// and without regard to case, so every key that once reached a field still
// reaches it.
func currentKey(quoted []byte) ([]byte, bool) {
	key := string(quoted[1 : len(quoted)-1])
	if strings.IndexByte(key, '\\') >= 0 && json.Unmarshal(quoted, &key) != nil {
		return nil, false
	}
	for old, current := range oldKeys {
		if strings.EqualFold(key, old) {
			return []byte(`"` + current + `"`), true
		}
	}
	return nil, false
}
