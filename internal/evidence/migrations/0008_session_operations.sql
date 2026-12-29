-- The session tools ask whether an earlier session of an account used an
-- operation. This index answers that with one lookup per earlier session.
CREATE INDEX session_requests_operation ON session_requests (source, session_ref, operation);
