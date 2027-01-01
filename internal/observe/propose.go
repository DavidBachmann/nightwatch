package observe

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// QuestionKind says what the owner decides, and what a yes does.
type QuestionKind string

const (
	// QuestionTrust asks whether the application sets Path after it
	// authenticates the request. A yes adds Path to TrustedFields.
	QuestionTrust QuestionKind = "trust"
	// QuestionUniqueIDs asks whether request IDs are unique across
	// processes, restarts and instances. A yes sets RequestIDsUnique.
	QuestionUniqueIDs QuestionKind = "unique_ids"
	// QuestionRoutes asks the owner to list AllowedRoutes for a raw URL
	// field. No mapping works until the list exists.
	QuestionRoutes QuestionKind = "routes"
	// QuestionUnsupported explains why the sample cannot map. The logs must
	// change; no answer helps.
	QuestionUnsupported QuestionKind = "unsupported"
)

// Answers that a question can offer.
const (
	AnswerYes    = "yes"
	AnswerNo     = "no"
	AnswerUnsure = "unsure"
)

// Question is a decision that only the owner can make. Its text names
// paths, never values.
type Question struct {
	Kind QuestionKind `json:"kind"`
	// Field is the observation field, such as "tenant_ref".
	Field string `json:"field,omitempty"`
	Path  string `json:"path,omitempty"`
	// Answers lists the choices, such as yes, no and unsure. It is empty
	// when the owner must supply input or change the logs.
	Answers []string `json:"answers,omitempty"`
	Text    string   `json:"text"`
}

// Accept applies the owner's yes to m. Only trust and unique_ids questions
// have a yes; the others need input. Any other answer leaves m as it is, so
// unsure acts like no.
func (q Question) Accept(m Mapping) (Mapping, error) {
	switch q.Kind {
	case QuestionTrust:
		if !slices.Contains(m.TrustedFields, q.Path) {
			m.TrustedFields = append(slices.Clone(m.TrustedFields), q.Path)
		}
	case QuestionUniqueIDs:
		m.RequestIDsUnique = true
	default:
		return m, fmt.Errorf("a %s question needs more than a yes", q.Kind)
	}
	return m, nil
}

// exampleCompletion is a minimal line that Propose and the reader support.
const exampleCompletion = `{"event":"request.completed","time":1798429260000,"method":"GET","route":"/v1/items/:id","res":{"statusCode":200}}`

// Candidate paths, in order of preference.
var (
	markerKeys     = []string{"event", "msg", "message", "type", "kind"}
	statusPaths    = []string{"res.statusCode", "statusCode", "status", "status_code", "res.status", "response.status", "response.statusCode"}
	methodPaths    = []string{"method", "req.method", "request.method", "http.method"}
	routePaths     = []string{"route", "routeTemplate", "route_template", "routePath", "routerPath", "http.route"}
	rawURLPaths    = []string{"req.url", "url", "req.originalUrl", "request.url"}
	timePaths      = []string{"time", "timestamp", "ts", "@timestamp"}
	requestIDPaths = []string{"reqId", "requestId", "request_id", "requestID", "req_id", "req.id"}
	rowsPaths      = []string{"rows", "rowCount", "row_count", "rowsReturned", "rows_returned", "records"}
	// A field named only region can be the one of the app itself.
	callerRegionPaths = []string{"callerRegion", "caller_region", "clientRegion", "client_region", "edgeRegion", "edge_region"}
	recordRefsPaths   = []string{"recordRefs", "record_refs"}
)

var (
	completionWord = regexp.MustCompile(`(?i)(^|[^a-z])(completed?|finished)([^a-z]|$)`)
	// plainMarker keeps a marker free of digits and addresses, so a
	// free-text message with a value in it never becomes a rule.
	plainMarker = regexp.MustCompile(`^[A-Za-z][A-Za-z ._:/-]{0,63}$`)
	// counterID matches stock per-process request IDs: Fastify's "req-"
	// plus a base-36 counter. pino-http's integer IDs are JSON numbers.
	counterID       = regexp.MustCompile(`^req-[0-9a-z]+$`)
	routeParam      = regexp.MustCompile(`^(?::([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})$`)
	stripSeparators = strings.NewReplacer("_", "", "-", "", ".", "")
)

// Names that suggest a ref, matched against a key in lower case without
// separators. A name alone never makes a field trusted.
var (
	credentialWords  = []string{"credential", "apikey", "keyid", "tokenid", "accesskey", "clientid"}
	integrationWords = []string{"integration", "vendor", "partner"}
	tenantWords      = []string{"tenant", "organization", "orgid", "workspace", "customer", "account"}
)

// Propose reads sample lines, usually the first lines of an export, and
// proposes a mapping. It recognizes a custom completion event with a route
// template, and the pino-http default line that Express and NestJS write.
// Every credential, integration and tenant candidate comes with its own
// trust question and stays untrusted until the owner answers yes; a caller
// asks these only when the owner wants that answer. Known counter IDs stay
// unmapped, with no question. When no line names the app, Source stays
// empty. A question of kind unsupported means that no mapping can work.
func Propose(sample [][]byte) (Mapping, []Question) {
	m := Mapping{Version: MappingVersion, TrustedFields: []string{}, AllowedRoutes: []string{}}
	var apps []map[string]any
	names := map[string]bool{}
	for _, line := range sample {
		top, code := decodeObject(bytes.TrimSpace(line))
		if code != "" {
			continue
		}
		app, env, _, f := unwrap(top)
		if f != nil {
			continue
		}
		if env != nil {
			if name, res := flyAppName.lookup(env); res == found {
				if s, ok := name.(string); ok && refPattern.MatchString(s) {
					names[s] = true
				}
			}
		}
		apps = append(apps, app)
	}
	if len(names) == 1 {
		for name := range names {
			m.Source = name
		}
	}

	marker, completions := findCompletions(apps)
	if completions == nil {
		return m, []Question{{Kind: QuestionUnsupported, Text: "No line in the sample looks like a completed request with a status. " +
			"A supported line holds a completion marker, the completion time, the method, the route template and the status, such as " +
			exampleCompletion}}
	}
	m.Completed = marker
	f := &m.Fields
	f.Status = pickPath(completions, statusPaths, isStatus)
	f.Method = pickPath(completions, methodPaths, isMethod)
	f.RouteTemplate = pickPath(completions, routePaths, isTemplateValue)
	if f.RouteTemplate != "" && routesLookRaw(valueCounts(completions, f.RouteTemplate)) {
		// Each value looks like a template, but the set looks like raw paths,
		// so the field needs approved templates.
		f.RawURL, f.RouteTemplate = f.RouteTemplate, ""
	}
	if f.RouteTemplate == "" && f.RawURL == "" {
		f.RawURL = pickPath(completions, rawURLPaths, isRawPath)
	}
	f.Time, m.TimeUnit = pickTime(completions)

	var missing []string
	for _, req := range []struct{ name, path string }{
		{"time", f.Time}, {"method", f.Method}, {"route template", f.RouteTemplate + f.RawURL},
	} {
		if req.path == "" {
			missing = append(missing, req.name)
		}
	}
	if len(missing) > 0 {
		text := "Completion lines have no " + strings.Join(missing, " or ") + ". "
		if f.Method == "" && hasPath(completions, "reqId") {
			text += "Stock Fastify writes the method and the URL on a separate incoming request line. " +
				"Nightwatch does not join two lines. "
		}
		text += "Log them on the completion line, such as " + exampleCompletion
		return m, []Question{{Kind: QuestionUnsupported, Text: text}}
	}

	var questions []Question
	if f.RawURL != "" {
		questions = append(questions, Question{Kind: QuestionRoutes, Field: "raw_url", Path: f.RawURL,
			Text: f.RawURL + " holds raw URLs. List the route templates that the app serves, such as /v1/items/:id. " +
				"Nightwatch matches each path in memory, keeps only the template and counts the paths that match none."})
	}

	// Integer and "req-" IDs are per-process counters. They repeat across
	// instances and after restarts, so the file position identifies lines.
	if id := pickPath(completions, requestIDPaths, isRefValue); id != "" && !allCounters(completions, id) {
		f.RequestID = id
		questions = append(questions, Question{Kind: QuestionUniqueIDs, Field: "request_id", Path: id,
			Answers: []string{AnswerYes, AnswerNo, AnswerUnsure},
			Text: "Is " + id + " unique across processes, restarts and instances? " +
				"Answer yes only if the producer guarantees it, as with a UUID. " +
				"A yes lets Nightwatch list request IDs for a vendor. " +
				"With no or unsure, each line counts as one completion and possible duplicates are flagged."})
	}
	f.CallerRegion = pickPath(completions, callerRegionPaths, isRefValue)
	f.Rows = pickPath(completions, rowsPaths, isCount)
	f.RecordRefs = pickPath(completions, recordRefsPaths, isRefList)

	questions = append(questions, proposeRefs(completions, &m)...)
	return m, questions
}

// findCompletions picks the most common completion marker among lines that
// also hold a status.
func findCompletions(apps []map[string]any) (Completion, []map[string]any) {
	var best Completion
	bestCount := 0
	for _, key := range markerKeys {
		counts := map[string]int{}
		for _, app := range apps {
			if s, ok := app[key].(string); ok && plainMarker.MatchString(s) && completionWord.MatchString(s) &&
				pickPath([]map[string]any{app}, statusPaths, isStatus) != "" {
				counts[s]++
			}
		}
		for _, value := range slices.Sorted(maps.Keys(counts)) {
			if counts[value] > bestCount {
				best, bestCount = Completion{Field: key, Equals: value}, counts[value]
			}
		}
	}
	if bestCount == 0 {
		return Completion{}, nil
	}
	var out []map[string]any
	for _, app := range apps {
		if s, ok := app[best.Field].(string); ok && s == best.Equals {
			out = append(out, app)
		}
	}
	return best, out
}

// pickPath returns the candidate that holds an accepted value on the most
// lines. A candidate with any value that accept refuses never qualifies.
func pickPath(objs []map[string]any, candidates []string, accept func(any) bool) string {
	best, bestCount := "", 0
	for _, path := range candidates {
		p := compilePath(path)
		n := 0
		for _, obj := range objs {
			v, res := p.lookup(obj)
			if res == absent {
				continue
			}
			if res == ambiguous || !accept(v) {
				n = -1
				break
			}
			n++
		}
		if n > bestCount {
			best, bestCount = path, n
		}
	}
	return best
}

func valueCounts(objs []map[string]any, path string) map[string]int {
	p := compilePath(path)
	counts := map[string]int{}
	for _, obj := range objs {
		if v, res := p.lookup(obj); res == found {
			if s, ok := v.(string); ok {
				counts[s]++
			}
		}
	}
	return counts
}

func hasPath(objs []map[string]any, path string) bool {
	p := compilePath(path)
	for _, obj := range objs {
		if _, res := p.lookup(obj); res == found {
			return true
		}
	}
	return false
}

// pickTime finds the completion time and its unit. Epoch numbers above
// 1e11 are milliseconds; smaller ones are seconds.
func pickTime(objs []map[string]any) (string, TimeUnit) {
	for _, unit := range []TimeUnit{TimeUnixMillis, TimeUnixSeconds, TimeRFC3339} {
		accept := func(v any) bool {
			if _, ok := parseTime(v, unit); !ok {
				return false
			}
			n, isNumber := v.(json.Number)
			switch unit {
			case TimeUnixMillis:
				return isNumber && len(strings.Split(string(n), ".")[0]) >= 12
			case TimeUnixSeconds:
				return isNumber && len(strings.Split(string(n), ".")[0]) <= 11
			}
			return !isNumber
		}
		if path := pickPath(objs, timePaths, accept); path != "" {
			return path, unit
		}
	}
	return "", ""
}

func allCounters(objs []map[string]any, path string) bool {
	p := compilePath(path)
	for _, obj := range objs {
		v, res := p.lookup(obj)
		if res != found {
			continue
		}
		switch x := v.(type) {
		case json.Number:
		case string:
			if !counterID.MatchString(x) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// proposeRefs finds credential, integration and tenant candidates among the
// top-level fields. It maps each one and asks the owner to trust it.
func proposeRefs(objs []map[string]any, m *Mapping) []Question {
	used := map[string]bool{m.Completed.Field: true}
	f := &m.Fields
	for _, path := range []string{f.Time, f.RequestID, f.Method, f.RouteTemplate, f.RawURL, f.Status, f.CallerRegion, f.Rows, f.RecordRefs} {
		if path != "" {
			used[strings.Split(path, ".")[0]] = true
		}
	}
	// Fly's own fields share the top level in a merged Loki line.
	for _, key := range []string{"fly", "host", "log", "timestamp", envelopeMessage} {
		used[key] = true
	}

	params := map[string]bool{}
	if f.RouteTemplate != "" {
		p := compilePath(f.RouteTemplate)
		for _, obj := range objs {
			v, _ := p.lookup(obj)
			route, _ := v.(string)
			for seg := range strings.SplitSeq(route, "/") {
				if sub := routeParam.FindStringSubmatch(seg); sub != nil {
					params[sub[1]+sub[2]] = true
				}
			}
		}
	}

	// Candidates are top-level keys and the keys of one nested object, such
	// as auth.keyId. A key that fails the path segment rule is never named,
	// so a hostile key cannot reach a question.
	paths := map[string]bool{}
	for _, obj := range objs {
		for key, v := range obj {
			if used[key] || !segmentPattern.MatchString(key) {
				continue
			}
			child, ok := v.(map[string]any)
			if !ok {
				paths[key] = true
				continue
			}
			if clientInput(key) {
				continue
			}
			for sub, sv := range child {
				if _, nested := sv.(map[string]any); !nested && segmentPattern.MatchString(sub) {
					paths[key+"."+sub] = true
				}
			}
		}
	}
	var credential, integration, tenant, paramTenant string
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		// The reader takes null and an empty string as no value. Many apps log
		// one of them as the caller of a refused request.
		refs := 0
		refOrNone := func(v any) bool {
			if v == nil || v == any("") {
				return true
			}
			refs++
			return isRefValue(v)
		}
		if pickPath(objs, []string{path}, refOrNone) == "" || refs == 0 {
			continue
		}
		leaf := path[strings.LastIndex(path, ".")+1:]
		name := stripSeparators.Replace(strings.ToLower(leaf))
		switch {
		case credential == "" && containsAny(name, credentialWords):
			credential = path
		case integration == "" && containsAny(name, integrationWords):
			integration = path
		case tenant == "" && containsAny(name, tenantWords):
			tenant = path
		case paramTenant == "" && params[path]:
			paramTenant = path
		}
	}
	if tenant == "" {
		tenant = paramTenant
	}

	const trust = " Answer yes only if the application sets it after it authenticates the request, so a client cannot choose it. " +
		"A header, a URL parameter or a field name alone does not show this."
	var questions []Question
	for _, ref := range []struct {
		field, path, role string
		dst               *string
	}{
		{"credential_ref", credential, "the credential that authenticated the request", &f.CredentialRef},
		{"integration_ref", integration, "the integration that owns the credential", &f.IntegrationRef},
		{"tenant_ref", tenant, "the customer, or tenant, of the request", &f.TenantRef},
	} {
		if ref.path == "" {
			continue
		}
		*ref.dst = ref.path
		text := ref.path + " looks like " + ref.role + "." + trust
		if ref.path == paramTenant {
			text += " It has the name of a route parameter, which the client chooses."
		}
		questions = append(questions, Question{Kind: QuestionTrust, Field: ref.field, Path: ref.path,
			Answers: []string{AnswerYes, AnswerNo}, Text: text})
	}
	return questions
}

// clientInput reports whether a nested object holds what the client sent,
// such as headers, a query or a body, rather than what the app decided.
func clientInput(key string) bool {
	k := strings.ToLower(key)
	switch k {
	case "req", "res", "request", "response", "err", "error":
		return true
	}
	return containsAny(k, []string{"header", "cookie", "query", "param", "body"})
}

func containsAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

func isStatus(v any) bool {
	n, ok := parseStatus(v)
	return ok && n >= 100 && n <= 599
}

func isMethod(v any) bool {
	s, ok := v.(string)
	return ok && methodPattern.MatchString(s)
}

func isTemplateValue(v any) bool {
	s, ok := v.(string)
	return ok && isRouteTemplate(s)
}

func isRawPath(v any) bool {
	s, ok := v.(string)
	return ok && strings.HasPrefix(s, "/")
}

func isRefValue(v any) bool {
	_, ok := parseRef(v)
	return ok
}

func isCount(v any) bool {
	_, ok := parseCount(v)
	return ok
}

func isRefList(v any) bool {
	_, ok := parseRefs(v)
	return ok
}
