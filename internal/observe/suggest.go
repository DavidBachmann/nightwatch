package observe

import (
	"bytes"
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// maxSuggestions bounds SuggestTemplates. The owner reviews every
// suggestion before approval, and a longer list stops being reviewable. A
// route left out shows up in the outside-routes count after the read.
const maxSuggestions = 20

// versionSegment is the one shape with a digit that stays literal, such as
// "v1" in /api/v1/items.
var versionSegment = regexp.MustCompile(`^v[0-9]{1,3}$`)

// SuggestTemplates proposes route templates for the raw URL field of m,
// from the completions in sample, for the owner to approve. It drops the
// query and fragment, and replaces every segment that looks like a value
// with a ":paramN" placeholder: digits, hex, UUIDs, IP addresses, anything
// with "@" or a character outside a plain literal, and any other segment
// that holds a digit. It returns at most 20 distinct templates, the most
// frequent first. A value of letters only, such as a user name, stays
// literal, so the owner must review each suggestion.
func SuggestTemplates(sample [][]byte, m Mapping) []string {
	if m.Fields.RawURL == "" || !pathPattern.MatchString(m.Completed.Field) || !pathPattern.MatchString(m.Fields.RawURL) {
		return nil
	}
	completed, rawURL := compilePath(m.Completed.Field), compilePath(m.Fields.RawURL)
	counts := map[string]int{}
	for _, line := range sample {
		top, code := decodeObject(bytes.TrimSpace(line))
		if code != "" {
			continue
		}
		app, _, f := unwrap(top)
		if f != nil {
			continue
		}
		marker, _ := completed.lookup(app)
		if s, ok := marker.(string); !ok || s != m.Completed.Equals {
			continue
		}
		v, res := rawURL.lookup(app)
		raw, ok := v.(string)
		if res != found || !ok {
			continue
		}
		segments, ok := rawSegments(raw)
		if !ok {
			continue
		}
		if template, ok := suggestTemplate(segments); ok {
			counts[template]++
		}
	}
	templates := slices.SortedFunc(maps.Keys(counts), func(a, b string) int {
		return cmp.Or(cmp.Compare(counts[b], counts[a]), strings.Compare(a, b))
	})
	return templates[:min(len(templates), maxSuggestions)]
}

// suggestTemplate turns path segments into a template that keeps only
// literal segments. It refuses a result that is not a valid allowed route.
func suggestTemplate(segments []string) (string, bool) {
	var b strings.Builder
	params := 0
	for _, seg := range segments {
		b.WriteByte('/')
		if seg != "" && valueSegment(seg) {
			params++
			b.WriteString(":param" + strconv.Itoa(params))
			continue
		}
		b.WriteString(seg)
	}
	template := b.String()
	if _, ok := parsePattern(template); !ok {
		return "", false
	}
	return template, true
}

func valueSegment(seg string) bool {
	return !literalSegment.MatchString(seg) || looksLikeValue(seg) ||
		(strings.ContainsAny(seg, "0123456789") && !versionSegment.MatchString(seg))
}
