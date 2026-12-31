package evidence

// Gap and error codes for tool calls. Each code has one fixed detail, and a
// gap is built from its code alone, so no gap can carry a value from the
// data or from the caller.
const (
	codeGrantInvalid         = "grant_invalid"
	codeGrantExpired         = "grant_expired"
	codeGrantLifetimeTooLong = "grant_lifetime_too_long"
	codeUnknownTool          = "unknown_tool"
	codeInvalidBody          = "invalid_body"
	codeInvalidArgs          = "invalid_args"
	codeCaseMismatch         = "case_mismatch"
	codeCaseNotFound         = "case_not_found"
	codeRoleNotAllowed       = "role_not_allowed"
	codeToolNotGranted       = "tool_not_granted"
	codeBudgetExhausted      = "budget_exhausted"
	codeWindowOutsideGrant   = "window_outside_grant"
	codeCredentialNotInCase  = "credential_not_in_case"
	codeIntegrationNotInCase = "integration_not_in_case"
	codeIdentityNotFound     = "identity_not_found"
	codeCredentialNotConfig  = "credential_not_configured"
	codeDeploymentNotFound   = "deployment_history_not_found"
	codeSourceNotConfigured  = "source_not_configured"
	codeToolTimeout          = "tool_timeout"
	codeEvidenceUnavailable  = "evidence_unavailable"
	codeWindowClamped        = "window_clamped"
	codeTimeClamped          = "time_clamped"
	codeCoveragePartial      = "scheduler_coverage_partial"
	codeCoverageNone         = "scheduler_coverage_none"
	codeRecordRefsMissing    = "record_refs_missing"
	codeRowCountMissing      = "row_count_missing"
	codeNoPriorRelease       = "no_prior_release"
	codeNoAdvisory           = "no_advisory"
	codeSeveralAdvisories    = "several_advisories_apply"
	codeLinkMissing          = "link_missing"
	codeLinkConflicting      = "link_conflicting"
	codePrincipalMismatch    = "principal_mismatch"
	codeJobNotLinked         = "job_not_linked"
	codeCaseRequestUnknown   = "case_request_unknown"
	codeRequestNotFound      = "request_not_found"
	codeOperationMismatch    = "operation_mismatch"
	codeTimeMismatch         = "time_mismatch"
	// The change source's coverage of an ownership_history window.
	codeHistoryCoveragePartial = "history_coverage_partial"
	codeHistoryCoverageNone    = "history_coverage_none"
	// The limits of a compare_response_shape comparison.
	codeEarlierWindowEmpty = "earlier_window_empty"
	codeEarlierWindowShort = "earlier_window_short"
	codeReceiptsBehind     = "receipts_behind"
	// The config has no scheduler, so no signed job history exists to
	// match requests against.
	codeJobSourceNotConnected = "job_source_not_connected"
	// A case about failed sign-ins names no credential, and only such a case
	// may use the session tools.
	codeCaseWithoutCredential = "case_without_credential"
	codeCaseNotSignIn         = "case_not_sign_in"
	codeSessionNotInWindow    = "session_not_in_window"
	codeSessionRecordsMissing = "session_record_refs_missing"
	// The session source of a sign-in case, and how much of a time range
	// its delivery marks cover.
	codeSessionSourceNotBound      = "session_source_not_bound"
	codeSessionSourceSilent        = "session_source_silent"
	codeSessionRecordsBehind       = "session_records_behind"
	codeSessionDeliveryInterrupted = "session_delivery_interrupted"
	// Whether a session used an operation that is new for its account.
	codeNewOperationUnknown = "new_operation_unknown"
	// The request tools answer only a case that a watch opened, and such a
	// case answers no other tool.
	codeCaseNotWatch      = "case_not_watch"
	codeCaseIsWatch       = "case_is_watch"
	codeRequestSetMissing = "request_set_missing"
	codeRequestsMissing   = "requests_missing"
	// The errors of a requestset question, by their fixed text.
	codeUnknownPeriod    = "unknown_period"
	codeUnknownGroupBy   = "unknown_group_by"
	codeUnknownOperation = "unknown_operation"
	codeUnknownCaller    = "unknown_caller"
	codeUnknownOutcome   = "unknown_outcome"
	codeUnknownFilter    = "unknown_filter"
)

func gapFor(code string) gap { return gap{Code: code, Detail: gapDetail(code)} }

func gapDetail(code string) string {
	switch code {
	case codeGrantInvalid:
		return "The case grant is missing or invalid."
	case codeGrantExpired:
		return "The case grant has expired."
	case codeGrantLifetimeTooLong:
		return "The case grant expires later than this service allows."
	case codeUnknownTool:
		return "No tool has this name."
	case codeInvalidBody:
		return "The request body is not a JSON object with case_id and args, or it is too large."
	case codeInvalidArgs:
		return "The args are missing a required field, have an unknown field, or hold a value of the wrong form. Times are RFC 3339, and window_end must be after window_start."
	case codeCaseMismatch:
		return "The grant is for a different case."
	case codeCaseNotFound:
		return "No signal is registered for this case."
	case codeRoleNotAllowed:
		return "The grant role may not call tools."
	case codeToolNotGranted:
		return "The grant does not allow this tool."
	case codeBudgetExhausted:
		return "The grant has used all of its tool calls."
	case codeWindowOutsideGrant:
		return "The requested window does not overlap the grant window."
	case codeCredentialNotInCase:
		return "credential_ref must name the case credential."
	case codeIntegrationNotInCase:
		return "integration_ref must name the case integration."
	case codeIdentityNotFound:
		return "No identity history exists for the case credential."
	case codeCredentialNotConfig:
		return "The case credential has no baseline or approved dataset scope on the evidence service."
	case codeDeploymentNotFound:
		return "No deployment history exists for the case service."
	case codeSourceNotConfigured:
		return "The evidence service has no source for this evidence. Connect one to answer this question."
	case codeJobSourceNotConnected:
		return "No job history is connected."
	case codeToolTimeout:
		return "The evidence query did not finish in time."
	case codeEvidenceUnavailable:
		return "The evidence store did not answer or did not record the call."
	case codeWindowClamped:
		return "The requested window extends past the grant window. The tool used only the part inside it."
	case codeTimeClamped:
		return "The requested time is outside the grant window. The tool used the nearest time inside it."
	case codeCoveragePartial:
		return "The scheduler has reported approved jobs for only part of the window. Unmatched requests after that point may belong to jobs it has not reported yet."
	case codeCoverageNone:
		return "The scheduler has not reported approved jobs for any part of the window. Unmatched requests are unattributed, not unapproved."
	case codeRecordRefsMissing:
		return "Some successful responses did not list record refs. distinct_records is unknown, and rows_returned may count a record more than once."
	case codeRowCountMissing:
		return "Some successful responses reported neither record refs nor a row count. rows_returned leaves them out, and compare_response_shape counts them in its unknown group."
	case codeNoPriorRelease:
		return "No recorded release precedes the requested time."
	case codeNoAdvisory:
		return "No curated advisory names the case integration."
	case codeSeveralAdvisories:
		return "More than one advisory applies to the window. This result describes the one with the largest overlap."
	case codeLinkMissing:
		return "The gateway or the scheduler has no record that ties the request to a job, so the request has no link."
	case codeLinkConflicting:
		return "The gateway or the scheduler has more than one record for the request or its job, so the request has no link."
	case codeOperationMismatch:
		return "The gateway names another operation for the request than the case does, so the request has no link."
	case codeTimeMismatch:
		return "The gateway records the request more than 60 seconds from its response receipt, or the scheduler created the job after the request, so the request has no link."
	case codePrincipalMismatch:
		return "The gateway and the scheduler name different principals, or the gateway names another credential, so the request has no link."
	case codeJobNotLinked:
		return "The case's request does not link to this job now, or link_request never linked it in this case."
	case codeCaseRequestUnknown:
		return "No case signal for this window names a request, so link_request does not know which request to link."
	case codeHistoryCoveragePartial:
		return "The change source has signed the credential's changes for only part of the window. A handover after that point may be missing."
	case codeHistoryCoverageNone:
		return "The change source has not signed the credential's changes for any part of the window, so no handover list is complete."
	case codeEarlierWindowEmpty:
		return "No successful response of the case credential falls in the earlier window. The service cannot tell a quiet window from a gap in the receipt feed."
	case codeEarlierWindowShort:
		return "The earlier window reaches past the grant window, so the tool compared a shorter earlier window."
	case codeReceiptsBehind:
		return "The newest response receipt is older than the end of the window, so the receipt feed may not have delivered every response yet."
	case codeCaseWithoutCredential:
		return "The case is about failed sign-ins and names no credential or integration, so this tool has nothing to scope its query to."
	case codeCaseNotSignIn:
		return "Only a case about failed sign-ins may use this tool."
	case codeSessionNotInWindow:
		return "No session of the case's session source with this ref started inside the case's signal window."
	case codeSessionRecordsMissing:
		return "Some requests of the session did not list record refs. distinct_records is null for their operation, and rows may count a record more than once."
	case codeSessionSourceNotBound:
		return "No session source is bound to the case's service and environment, so no session records can answer for this case."
	case codeSessionSourceSilent:
		return "The session source has sent no delivery mark that reaches this time range. Missing session records cannot be told from zero sessions."
	case codeSessionRecordsBehind:
		return "The session source has delivered its records only up to a time inside this range. Sessions and requests after that time may be missing."
	case codeSessionDeliveryInterrupted:
		return "The session source restarted without a clean stop or lost records during this time range, so some session records may be missing."
	case codeNewOperationUnknown:
		return "Whether some operations are new for their account is unknown. One delivery run must cover the account's sessions from its first session, and none does."
	case codeCaseNotWatch:
		return "Only a case that a watch opened may use this tool."
	case codeCaseIsWatch:
		return "A watch opened the case. It answers only summarize_requests and compare_periods."
	case codeRequestSetMissing:
		return "The detector has stored no copy of the requests for this case, so no request can be counted."
	case codeRequestsMissing:
		return "The copy may lack requests of a period whose coverage is not complete. A count of zero in such a period does not show that nothing happened."
	case codeUnknownPeriod:
		return "period names no period of the copy. compare_periods lists them all."
	case codeUnknownGroupBy:
		return "group_by must be operation, caller, outcome, status, region or tenant. The copy for a question also takes rows."
	case codeUnknownOperation:
		return "The copy holds no request for filter.operation. Use a key from an answer that groups by operation."
	case codeUnknownCaller:
		return "The copy has no caller with the ref in filter.caller. Use a key from an answer that groups by caller."
	case codeUnknownOutcome:
		return "filter.outcome must be success, denied, client_error or server_error."
	case codeUnknownFilter:
		return "Only the copy for a question takes filter.region and filter.rows."
	case codeRequestNotFound:
		return "No response receipt in the window names the case's request for the case credential, so the request has no link."
	}
	return "No detail is defined for this code."
}
