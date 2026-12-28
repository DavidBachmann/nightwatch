package observe

import (
	"path"
	"strings"
)

var (
	// rootWords may open a path that has no version or API prefix.
	rootWords = map[string]bool{"graphql": true, "webhooks": true, "webhook": true, "oauth": true, "oauth2": true,
		"static": true, "assets": true, ".well-known": true}
	// collectionWords name one thing or a set of them, so the segment after
	// one may hold a person, a company or a domain. A plural word that
	// collectionSegment matches counts too.
	collectionWords = map[string]bool{"user": true, "customer": true, "account": true, "person": true, "people": true,
		"tenant": true, "org": true, "organization": true, "organisation": true, "team": true, "member": true,
		"client": true, "company": true, "workspace": true, "group": true, "owner": true, "contact": true,
		"partner": true, "vendor": true, "merchant": true, "domain": true, "site": true}
	// fileExtensions are the extensions of a file name that a route may
	// serve, such as export.csv.
	fileExtensions = map[string]bool{"csv": true, "tsv": true, "json": true, "jsonl": true, "ndjson": true, "xml": true,
		"txt": true, "pdf": true, "zip": true, "gz": true, "xls": true, "xlsx": true, "html": true, "htm": true,
		"js": true, "css": true, "png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "ico": true,
		"webp": true, "ics": true, "yaml": true, "yml": true, "md": true, "parquet": true}
)

// StorableNewRoute reports whether a route template outside the approved
// routes may be stored as an unapproved route. Nightwatch stores such a
// template only when no literal segment may hold a customer value:
//
//   - the first segment is a version, such as v1, a prefix, such as api, or
//     a common route word, such as health;
//   - no segment follows a collection word, plural or singular, such as
//     users or customer, unless it is a fixed route word, such as me;
//   - no segment holds a dot, a plus or a tilde, unless it is a file name
//     with a known extension, such as export.csv;
//   - no segment mixes letters and digits, unless it is a version.
//
// Placeholders, such as :id, are never values. Any other template stays
// on the line: the feed counts it and stores nothing of it.
func StorableNewRoute(route string) bool {
	if !isRouteTemplate(route) || len(reviewPositions(route)) > 0 {
		return false
	}
	segs := strings.Split(route[1:], "/")
	for i, seg := range segs {
		if seg == "" || placeholderSegment(seg) {
			continue
		}
		if i == 0 {
			if !versionSegment.MatchString(seg) && !prefixWords[seg] && !routeWords[seg] && !rootWords[seg] {
				return false
			}
			continue
		}
		if prev := segs[i-1]; collectionWord(prev) && !versionSegment.MatchString(seg) && !routeWords[seg] && !knownFile(seg) {
			return false
		}
		if strings.ContainsAny(seg, ".+~") && !knownFile(seg) {
			return false
		}
		if strings.ContainsAny(seg, "0123456789") && strings.ContainsFunc(seg, isLetter) &&
			!versionSegment.MatchString(seg) && !knownFile(seg) {
			return false
		}
	}
	return true
}

func placeholderSegment(seg string) bool {
	return strings.HasPrefix(seg, ":") || strings.HasPrefix(seg, "{") || strings.HasPrefix(seg, "*")
}

func collectionWord(seg string) bool {
	return collectionWords[seg] || (collectionSegment.MatchString(seg) && !fixedWord(seg))
}

// knownFile reports whether seg is a file name with a known extension and
// a name without digits, such as export.csv.
func knownFile(seg string) bool {
	ext := path.Ext(seg)
	name := strings.TrimSuffix(seg, ext)
	return fileSegment.MatchString(seg) && fileExtensions[strings.TrimPrefix(ext, ".")] &&
		!strings.ContainsAny(name, "0123456789")
}

func isLetter(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }
