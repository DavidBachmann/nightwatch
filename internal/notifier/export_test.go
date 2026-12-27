package notifier

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"
)

var record = []byte(`{"case_id": "NW-42", "timeline": [], "decision": "rotate"}`)

func exportBody(t *testing.T, change func(m map[string]any)) []byte {
	t.Helper()
	m := map[string]any{
		"case_id":        "NW-42",
		"file_name":      "NW-42 case record.json",
		"content_type":   "application/json",
		"content_base64": base64.StdEncoding.EncodeToString(record),
	}
	if change != nil {
		change(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (h *harness) export(body []byte) (int, map[string]any) {
	h.t.Helper()
	h.clock.Advance(time.Second)
	return h.request(routeExport, body, "", h.signer)
}

type formPart struct {
	name, fileName, contentType string
	data                        []byte
}

// readParts parses a multipart/form-data body in order.
func readParts(t *testing.T, c gatewayCall) []formPart {
	t.Helper()
	mt, params, err := mime.ParseMediaType(c.header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" {
		t.Fatalf("content type = %q, want multipart/form-data", c.header.Get("Content-Type"))
	}
	r := multipart.NewReader(bytes.NewReader(c.body), params["boundary"])
	var parts []formPart
	for {
		p, err := r.NextPart()
		if err == io.EOF {
			return parts
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(p)
		parts = append(parts, formPart{name: p.FormName(), fileName: p.FileName(), contentType: p.Header.Get("Content-Type"), data: data})
	}
}

func checkFilePart(t *testing.T, p formPart) {
	t.Helper()
	if p.name != "file" || p.fileName != "NW-42 case record.json" || p.contentType != "application/json" || !bytes.Equal(p.data, record) {
		t.Errorf("file part = %q %q %q %q", p.name, p.fileName, p.contentType, p.data)
	}
}

func TestExportUploadsToBox(t *testing.T) {
	h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) {
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"total_count": 1, "entries": [{"type": "file", "id": "1111", "name": "NW-42 case record.json"}]}`)
	})
	status, resp := h.export(exportBody(t, nil))
	if status != http.StatusOK {
		t.Fatalf("status = %d %v", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "accepted", "provider": "box", "provider_ref": "1111"})

	calls := h.gateway.recorded()
	if len(calls) != 1 || calls[0].path != "/v1/gateway/box/conn_b/api/2.0/files/content" {
		t.Fatalf("gateway calls = %+v", calls)
	}
	parts := readParts(t, calls[0])
	if len(parts) != 2 {
		t.Fatalf("got %d parts, want attributes then file", len(parts))
	}
	if parts[0].name != "attributes" || parts[0].fileName != "" {
		t.Errorf("first part = %q, want attributes", parts[0].name)
	}
	var attrs map[string]any
	if err := json.Unmarshal(parts[0].data, &attrs); err != nil {
		t.Fatal(err)
	}
	parent, _ := attrs["parent"].(map[string]any)
	if attrs["name"] != "NW-42 case record.json" || parent["id"] != folderID || len(attrs) != 2 || len(parent) != 1 {
		t.Errorf("attributes = %s", parts[0].data)
	}
	checkFilePart(t, parts[1])
}

func TestExportNameConflictUploadsVersion(t *testing.T) {
	for name, conflicts := range map[string]string{
		"object": `{"type": "file", "id": "2222", "name": "NW-42 case record.json"}`,
		"array":  `[{"type": "file", "id": "2222", "name": "NW-42 case record.json"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, func(n int, _ gatewayCall, w http.ResponseWriter) {
				if n == 1 {
					w.WriteHeader(http.StatusConflict)
					io.WriteString(w, `{"type": "error", "status": 409, "code": "item_name_in_use",
						"message": "Item with the same name already exists", "context_info": {"conflicts": `+conflicts+`}}`)
					return
				}
				io.WriteString(w, `{"total_count": 1, "entries": [{"type": "file", "id": "2222"}]}`)
			})
			status, resp := h.export(exportBody(t, nil))
			if status != http.StatusOK {
				t.Fatalf("status = %d %v", status, resp)
			}
			wantResponse(t, resp, map[string]any{"status": "accepted", "provider": "box", "provider_ref": "2222"})

			calls := h.gateway.recorded()
			if len(calls) != 2 || calls[1].path != "/v1/gateway/box/conn_b/api/2.0/files/2222/content" {
				t.Fatalf("gateway calls = %+v, want an upload then a version upload to file 2222", calls)
			}
			parts := readParts(t, calls[1])
			if len(parts) != 2 || parts[0].name != "attributes" || string(parts[0].data) != `{"name":"NW-42 case record.json"}` {
				t.Fatalf("version parts = %+v", parts)
			}
			checkFilePart(t, parts[1])
		})
	}
}

func TestExportConflictWithFolder(t *testing.T) {
	h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) {
		w.WriteHeader(http.StatusConflict)
		io.WriteString(w, `{"code": "item_name_in_use", "context_info": {"conflicts": {"type": "folder", "id": "3333"}}}`)
	})
	status, resp := h.export(exportBody(t, nil))
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d %v", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "failed", "provider": "box", "error_code": "item_name_in_use", "retryable": false})
	if n := len(h.gateway.recorded()); n != 1 {
		t.Errorf("gateway got %d requests, want 1", n)
	}
}

func TestExportFailureMapping(t *testing.T) {
	for _, tt := range []struct {
		status    int
		body      string
		code      string
		retryable bool
	}{
		{429, `{"code": "rate_limit_exceeded"}`, "rate_limit_exceeded", true},
		{403, `{"code": "access_denied_insufficient_permissions"}`, "access_denied_insufficient_permissions", false},
		{502, ``, "http_502", true},
		{201, `{"entries": []}`, "bad_provider_receipt", true},
	} {
		t.Run(tt.code, func(t *testing.T) {
			h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) {
				w.WriteHeader(tt.status)
				io.WriteString(w, tt.body)
			})
			status, resp := h.export(exportBody(t, nil))
			if status != http.StatusBadGateway {
				t.Fatalf("status = %d %v", status, resp)
			}
			wantResponse(t, resp, map[string]any{"status": "failed", "provider": "box", "error_code": tt.code, "retryable": tt.retryable})
		})
	}
}

func TestExportRejectsBadRequests(t *testing.T) {
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	tests := []struct {
		name   string
		change func(map[string]any)
		status int
		code   string
	}{
		{"content 1 byte over 1 MiB", set("content_base64", base64.StdEncoding.EncodeToString(make([]byte, 1<<20+1))), 413, "content_too_large"},
		{"content far over 1 MiB", set("content_base64", base64.StdEncoding.EncodeToString(make([]byte, 1<<20+4))), 413, "content_too_large"},
		{"content not base64", set("content_base64", "not base64!"), 422, "invalid_content"},
		{"content empty", set("content_base64", ""), 422, "invalid_content"},
		{"file name with a slash", set("file_name", "../NW-42.json"), 422, "invalid_file_name"},
		{"file name with a newline", set("file_name", "NW-42\r\n.json"), 422, "invalid_file_name"},
		{"file name with a trailing space", set("file_name", "NW-42.json "), 422, "invalid_file_name"},
		{"file name too long", set("file_name", strings.Repeat("n", 256)), 422, "invalid_file_name"},
		{"content type not a media type", set("content_type", "json; \r\nX-Evil: 1"), 422, "invalid_content_type"},
		{"case ID", set("case_id", "NW-x"), 422, "invalid_case_id"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) { t.Error("gateway called") })
			status, resp := h.export(exportBody(t, tt.change))
			if status != tt.status {
				t.Fatalf("status = %d, want %d (%v)", status, tt.status, resp)
			}
			wantResponse(t, resp, map[string]any{"status": "rejected", "error_code": tt.code})
		})
	}

	h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) { t.Error("gateway called") })
	if status, _ := h.request(routeExport, exportBody(t, nil), "", nil); status != http.StatusUnauthorized {
		t.Errorf("unsigned export status = %d, want 401", status)
	}
}

func TestExportAcceptsExactlyOneMiB(t *testing.T) {
	h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) {
		io.WriteString(w, `{"entries": [{"type": "file", "id": "1"}]}`)
	})
	body := exportBody(t, func(m map[string]any) { m["content_base64"] = base64.StdEncoding.EncodeToString(make([]byte, 1<<20)) })
	if status, resp := h.export(body); status != http.StatusOK {
		t.Fatalf("status = %d %v", status, resp)
	}
}

func TestExportWithoutBoxSection(t *testing.T) {
	h := newHarness(t, slackOK, func(c *Config, _ *deps) { c.Box = nil })
	status, resp := h.export(exportBody(t, nil))
	if status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d %v", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "unavailable", "provider": "box", "error_code": "provider_not_configured"})
}

// The stand-in checks every request in every test. This test makes sure
// each provider path runs at least once.
func TestNoCredentialHeaderReachesGateway(t *testing.T) {
	respond := func(_ int, c gatewayCall, w http.ResponseWriter) {
		switch {
		case strings.Contains(c.path, "/slack/"):
			io.WriteString(w, `{"ok": true, "ts": "1.2"}`)
		case strings.Contains(c.path, "/resend/"):
			io.WriteString(w, `{"id": "e-1"}`)
		default:
			io.WriteString(w, `{"entries": [{"type": "file", "id": "1"}]}`)
		}
	}
	for _, primary := range []string{ProviderSlack, ProviderResend} {
		h := newHarness(t, respond, func(c *Config, _ *deps) { c.Primary = primary })
		if status, resp := h.deliver(pageBody(t, nil), "k"); status != http.StatusOK {
			t.Fatalf("%s delivery = %d %v", primary, status, resp)
		}
		if status, resp := h.export(exportBody(t, nil)); status != http.StatusOK {
			t.Fatalf("Box export = %d %v", status, resp)
		}
		if n := len(h.gateway.recorded()); n != 2 {
			t.Errorf("gateway got %d requests, want 2", n)
		}
	}
}
