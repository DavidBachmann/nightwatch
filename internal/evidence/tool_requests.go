package evidence

import (
	"context"
	"slices"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// The request tools answer only a case that a watch opened, from the copy
// of requests that the detector stored for it. Their strict projection is
// the answer of package requestset, unchanged, so the detector can compute
// the same answer from its own copy and compare the two.
const (
	toolSummarizeRequests = "summarize_requests"
	toolComparePeriods    = "compare_periods"
)

// readsRequestSet reports a tool that answers from a case's request copy.
func readsRequestSet(tool string) bool {
	return tool == toolSummarizeRequests || tool == toolComparePeriods
}

// requestNames gives the operator the real value behind each caller and
// tenant ref that an answer or its filter names.
type requestNames struct {
	Callers map[string]string `json:"callers,omitempty"`
	Tenants map[string]string `json:"tenants,omitempty"`
}

type summaryOperator struct {
	requestset.Summary
	Names requestNames `json:"names"`
}

type comparisonOperator struct {
	requestset.Comparison
	Names requestNames `json:"names"`
}

func runSummarizeRequests(ctx context.Context, s *service, c toolCall, _ caseScope) toolResult {
	var a requestset.SummarizeArgs
	set, refused := s.requestQuestion(ctx, c, &a)
	if refused != nil {
		return *refused
	}
	sum, err := set.Summarize(a)
	if err != nil {
		return invalid(err.Error())
	}
	keys := make([]string, len(sum.Groups))
	for i, g := range sum.Groups {
		keys[i] = g.Key
	}
	op := summaryOperator{Summary: sum, Names: namesOf(set, a.GroupBy, keys, a.Filter)}
	r := answered(sum.Coverage, coverageGap(sum.Coverage), a, func(context.Context, *refMinter) (any, any, error) {
		return sum, op, nil
	})
	r.truncated = sum.OtherGroups > 0
	return r
}

func runComparePeriods(ctx context.Context, s *service, c toolCall, _ caseScope) toolResult {
	var a requestset.CompareArgs
	set, refused := s.requestQuestion(ctx, c, &a)
	if refused != nil {
		return *refused
	}
	cmp, err := set.Compare(a)
	if err != nil {
		return invalid(err.Error())
	}
	keys := make([]string, len(cmp.Groups))
	for i, g := range cmp.Groups {
		keys[i] = g.Key
	}
	coverage := comparedCoverage(cmp.Periods)
	op := comparisonOperator{Comparison: cmp, Names: namesOf(set, a.GroupBy, keys, a.Filter)}
	r := answered(coverage, coverageGap(coverage), a, func(context.Context, *refMinter) (any, any, error) {
		return cmp, op, nil
	})
	r.truncated = cmp.OtherGroups > 0
	return r
}

// requestQuestion decodes the args of a request tool into dst and loads the
// case's copy.
func (s *service) requestQuestion(ctx context.Context, c toolCall, dst any) (requestset.Set, *toolResult) {
	refuse := func(r toolResult) (requestset.Set, *toolResult) { return requestset.Set{}, &r }
	// The detector computes the answer again from the stored args, and
	// longer args are not stored.
	if len(c.args) > maxStoredArgsBytes {
		return refuse(invalid(codeInvalidArgs))
	}
	if r := decodeArgs(c.args, dst); r != nil {
		return refuse(*r)
	}
	set, found, err := s.loadRequestSet(ctx, c.caseID)
	switch {
	case err != nil:
		return refuse(s.unavailable(c, err))
	case !found:
		return refuse(missing(codeRequestSetMissing))
	case !span(set).within(c.grantWindow()):
		// An answer must equal the detector's, so it cannot be clamped.
		return refuse(denied(codeWindowOutsideGrant))
	}
	return set, nil
}

// comparedCoverage is complete or none only when every period is.
func comparedCoverage(periods []requestset.PeriodCount) string {
	first := periods[0].Coverage
	if slices.ContainsFunc(periods, func(p requestset.PeriodCount) bool { return p.Coverage != first }) {
		return coveragePartial
	}
	return first
}

func coverageGap(coverage string) []gap {
	if coverage == coverageComplete {
		return nil
	}
	return []gap{gapFor(codeRequestsMissing)}
}

// namesOf resolves only the refs that the answer shows and the caller that
// the filter names.
func namesOf(set requestset.Set, groupBy string, keys []string, f requestset.Filter) requestNames {
	var out requestNames
	callers := []string{f.Caller}
	switch groupBy {
	case requestset.ByCaller:
		callers = append(callers, keys...)
	case requestset.ByTenant:
		out.Tenants = resolve(set.Tenants(), keys)
	}
	out.Callers = resolve(set.Callers(), callers)
	return out
}

func resolve(refs map[string]string, keys []string) map[string]string {
	out := map[string]string{}
	for value, ref := range refs {
		if value != "" && slices.Contains(keys, ref) {
			out[ref] = value
		}
	}
	return out
}
