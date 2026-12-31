package notifier

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	archiveKey  = "inst/NW-66/archive/1"
	archiveName = "NW-66 2026-12-31 1300 Refused customer exports.pdf"
	folderID    = "123456789"
	boxBase     = "/v1/gateway/box/conn_b"
	newFile     = boxBase + "/upload/files/content"
	version77   = boxBase + "/upload/files/77/content"
	fileKey     = "NW-66-20261231T1300.pdf"
)

func withBox(c *Config, d *deps) {
	c.Archive = &Archive{Type: "box", FolderID: folderID}
	r := d.resolver.(*fakeResolver)
	slack := r.lookups["slack_bot"].Connector.GatewayBaseURL
	r.lookups["box"] = connected(strings.Replace(slack, "/v1/gateway/slack/conn_s", boxBase, 1))
}

func archiveBody(t *testing.T, change func(m map[string]any)) []byte {
	t.Helper()
	m := map[string]any{"subject": "NW-66", "name": archiveName, "file": fileKey, "content_base64": base64.StdEncoding.EncodeToString([]byte("%PDF-1.4"))}
	if change != nil {
		change(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// withFile names a file of NW-66 as the detector does, with the handle of an
// earlier receipt.
func (h *harness) withFile(id string) func(map[string]any) {
	return func(m map[string]any) {
		if id != "" {
			m["handle"] = h.svc.archiveHandle("NW-66", id)
		}
	}
}

func (h *harness) archive(body []byte, key string) (int, map[string]any) {
	h.t.Helper()
	h.clock.Advance(time.Second)
	return h.request(routeArchive, body, key, h.signer)
}

// boxAnswer is the scripted answer of Box to one call.
type boxAnswer struct {
	path   string
	status int
	body   string
}

func (h *harness) paths() []string {
	var out []string
	for _, c := range h.gateway.recorded() {
		out = append(out, c.path)
	}
	return out
}

// script answers each call in order and fails the test on another path.
func script(t *testing.T, answers ...boxAnswer) func(int, gatewayCall, http.ResponseWriter) {
	return func(n int, c gatewayCall, w http.ResponseWriter) {
		if n > len(answers) || c.path != answers[n-1].path {
			t.Errorf("call %d went to %s", n, c.path)
			w.WriteHeader(http.StatusTeapot)
			return
		}
		w.WriteHeader(answers[n-1].status)
		io.WriteString(w, answers[n-1].body)
	}
}

// boxFile is a file as Box shows it. The ID inside file_version is not the
// file's.
func boxFile(id string) string {
	return `{"type": "file", "id": "` + id + `", "file_version": {"type": "file_version", "id": "9000"}, "name": "x"}`
}

func stored(id string) string { return `{"total_count": 1, "entries": [` + boxFile(id) + `]}` }

func conflict(conflicts string) string {
	return `{"type": "error", "status": 409, "code": "item_name_in_use", "context_info": {"conflicts": ` + conflicts + `}}`
}

func TestArchiveUploads(t *testing.T) {
	file77 := boxFile("77")
	for name, tc := range map[string]struct {
		fileID  string
		answers []boxAnswer
		id      string
		// code is the error, and retryable says whether it can pass.
		code      string
		retryable bool
	}{
		"a new file":                {answers: []boxAnswer{{newFile, 201, stored("77")}}, id: "77"},
		"a new version":             {fileID: "77", answers: []boxAnswer{{version77, 201, stored("77")}}, id: "77"},
		"a new version with 200":    {fileID: "77", answers: []boxAnswer{{version77, 200, stored("77")}}, id: "77"},
		"the file is gone":          {fileID: "77", answers: []boxAnswer{{version77, 404, `{"code": "trashed"}`}, {newFile, 201, stored("78")}}, id: "78"},
		"conflict with an object":   {answers: []boxAnswer{{newFile, 409, conflict(file77)}, {version77, 201, stored("77")}}, id: "77"},
		"conflict with a list":      {answers: []boxAnswer{{newFile, 409, conflict("[" + file77 + "]")}, {version77, 201, stored("77")}}, id: "77"},
		"conflict without an ID":    {answers: []boxAnswer{{newFile, 409, conflict("null")}}, code: "item_name_in_use"},
		"conflict without a body":   {answers: []boxAnswer{{newFile, 409, ""}}, code: "item_name_in_use"},
		"conflict with a bad ID":    {answers: []boxAnswer{{newFile, 409, conflict(`{"id": "../0"}`)}}, code: "item_name_in_use"},
		"conflict with a lost file": {answers: []boxAnswer{{newFile, 409, conflict(file77)}, {version77, 404, ""}}, code: "http_404"},
		"no ID in the answer":       {answers: []boxAnswer{{newFile, 201, `{}`}}, code: "bad_provider_receipt"},
		"Box is down":               {fileID: "77", answers: []boxAnswer{{version77, 503, ""}}, code: "http_503", retryable: true},
		"rate limit":                {answers: []boxAnswer{{newFile, 429, `{"code": "rate_limit_exceeded"}`}}, code: "rate_limit_exceeded", retryable: true},
		"the sign-in ended":         {answers: []boxAnswer{{newFile, 401, ""}}, code: "connect_again"},
		"no permission":             {answers: []boxAnswer{{newFile, 403, `{"code": "access_denied_insufficient_permissions"}`}}, code: "access_denied_insufficient_permissions"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, script(t, tc.answers...), withBox)
			status, resp := h.archive(archiveBody(t, h.withFile(tc.fileID)), archiveKey)
			if len(h.gateway.recorded()) != len(tc.answers) {
				t.Errorf("calls = %v", h.paths())
			}
			if tc.id != "" {
				if status != http.StatusOK {
					t.Errorf("status = %d", status)
				}
				wantResponse(t, resp, map[string]any{"status": "accepted", "provider": "archive", "provider_ref": tc.id, "handle": h.svc.archiveHandle("NW-66", tc.id), "link": "https://app.box.com/file/" + tc.id})
				return
			}
			if status != http.StatusBadGateway {
				t.Errorf("status = %d", status)
			}
			wantResponse(t, resp, map[string]any{"status": "failed", "provider": "archive", "error_code": tc.code, "retryable": tc.retryable})
		})
	}
}

// Box reads the attributes first, and only a new file names the folder.
func TestArchiveForm(t *testing.T) {
	h := newHarness(t, script(t, boxAnswer{version77, 404, ""}, boxAnswer{newFile, 201, stored("78")}), withBox)
	h.archive(archiveBody(t, h.withFile("77")), archiveKey)
	for i, want := range []string{`{"name":"` + archiveName + `"}`, `{"name":"` + archiveName + `","parent":{"id":"123456789"}}`} {
		c := h.gateway.recorded()[i]
		_, params, err := mime.ParseMediaType(c.header.Get("Content-Type"))
		if err != nil {
			t.Fatal(err)
		}
		form := multipart.NewReader(strings.NewReader(string(c.body)), params["boundary"])
		var got []string
		for {
			p, err := form.NextPart()
			if err != nil {
				break
			}
			b, _ := io.ReadAll(p)
			got = append(got, p.FormName(), string(b))
		}
		if !slices.Equal(got, []string{"attributes", want, "file", "%PDF-1.4"}) {
			t.Errorf("form %d = %q", i, got)
		}
	}
}

// A repeated key returns the stored receipt, also after a restart, so a lost
// answer costs no second version.
func TestArchiveRepeatedKey(t *testing.T) {
	h := newHarness(t, script(t, boxAnswer{newFile, 201, stored("77")}), withBox)
	h.archive(archiveBody(t, nil), archiveKey)
	h.restart()
	if status, resp := h.archive(archiveBody(t, nil), archiveKey); status != http.StatusOK || resp["provider_ref"] != "77" || resp["link"] != "https://app.box.com/file/77" {
		t.Errorf("repeat = %d %v", status, resp)
	}
}

func TestArchiveRefusals(t *testing.T) {
	set := func(k, v string) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	for name, tc := range map[string]struct {
		change func(map[string]any)
		status int
		code   string
	}{
		"case ID":      {set("subject", "NW-0"), 422, "invalid_subject"},
		"another case": {set("name", "NW-67 x.pdf"), 422, "invalid_name"},
		"slash":        {set("name", "NW-66 a/b.pdf"), 422, "invalid_name"},
		"unsafe key":   {set("file", "NW-66-../x.pdf"), 422, "invalid_file"},
		"another key":  {set("file", "NW-67-20261231T1300.pdf"), 422, "invalid_file"},
		"control":      {set("name", "NW-66 a\nb.pdf"), 422, "invalid_name"},
		"not a PDF":    {set("name", "NW-66 a.exe"), 422, "invalid_name"},
		"long":         {set("name", "NW-66 "+strings.Repeat("a", 160)+".pdf"), 422, "invalid_name"},
		"empty":        {set("content_base64", ""), 422, "invalid_content"},
		"too large":    {set("content_base64", base64.StdEncoding.EncodeToString(make([]byte, maxExportContent+1))), 413, "content_too_large"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, script(t), withBox)
			status, resp := h.archive(archiveBody(t, tc.change), archiveKey)
			if status != tc.status || resp["error_code"] != tc.code {
				t.Errorf("answer = %d %v", status, resp)
			}
		})
	}
	t.Run("no archive section", func(t *testing.T) {
		h := newHarness(t, script(t))
		status, resp := h.archive(archiveBody(t, nil), archiveKey)
		if status != http.StatusServiceUnavailable {
			t.Errorf("status = %d", status)
		}
		wantResponse(t, resp, map[string]any{"status": "unavailable", "provider": "archive", "error_code": "archive_not_configured"})
	})
	t.Run("no signature", func(t *testing.T) {
		h := newHarness(t, script(t), withBox)
		if status, _ := h.request(routeArchive, archiveBody(t, nil), archiveKey, nil); status != http.StatusUnauthorized {
			t.Errorf("status = %d", status)
		}
	})
}

// A refusal makes the next upload look the connector up again.
func TestArchiveRefusalMarksTheConnectorStale(t *testing.T) {
	for _, refused := range []int{401, 403, 404} {
		h := newHarness(t, script(t, boxAnswer{newFile, refused, ""}, boxAnswer{newFile, 201, stored("77")}), withBox)
		h.archive(archiveBody(t, nil), archiveKey)
		before := h.resolver.count()
		h.archive(archiveBody(t, nil), archiveKey)
		if n := h.resolver.count(); n != before+1 {
			t.Errorf("status %d: %d lookups before and %d after", refused, before, n)
		}
	}
}

const rawArchive = `{"type": "http", "connector": "documents", "label": "Documents", "format": "raw",
	"create": {"path": "/cases/{file}"}, "link": "https://documents.example/cases/{file}", "check_path": "/cases"}`

func withArchive(t *testing.T, section string) option {
	return func(c *Config, d *deps) {
		c.Archive = &Archive{}
		if err := json.Unmarshal([]byte(section), c.Archive); err != nil {
			t.Fatal(err)
		}
		r := d.resolver.(*fakeResolver)
		r.lookups["documents"] = connected(strings.Replace(r.lookups["slack_bot"].Connector.GatewayBaseURL, "slack/conn_s", "custom_api/conn_d", 1))
	}
}

// A storage that takes the PDF as the body: the same request creates and
// replaces the file, an empty answer is a success, and the key is the ID.
func TestArchiveRawFormat(t *testing.T) {
	const path = "/v1/gateway/custom_api/conn_d/cases/" + fileKey
	h := newHarness(t, script(t, boxAnswer{path, 204, ""}, boxAnswer{path, 200, ""}, boxAnswer{path, 409, ""}, boxAnswer{path, 404, ""}),
		withArchive(t, rawArchive))
	for i, id := range []string{"", fileKey} {
		status, resp := h.archive(archiveBody(t, h.withFile(id)), fmt.Sprint(archiveKey, i))
		if status != http.StatusOK || resp["provider_ref"] != fileKey || resp["link"] != "https://documents.example/cases/"+fileKey {
			t.Errorf("upload %d = %d %v", i, status, resp)
		}
	}
	c := h.gateway.recorded()[1]
	if c.method != http.MethodPut || c.header.Get("Content-Type") != "application/pdf" || string(c.body) != "%PDF-1.4" {
		t.Errorf("request = %s %s %q", c.method, c.header.Get("Content-Type"), c.body)
	}
	for _, code := range []string{"http_409", "http_404"} {
		if status, resp := h.archive(archiveBody(t, h.withFile(fileKey)), code); status != http.StatusBadGateway || resp["error_code"] != code {
			t.Errorf("failure = %d %v", status, resp)
		}
	}
}

// A service can answer a raw upload with an ID of its own, which need not be
// a number.
func TestArchiveRawWithAnID(t *testing.T) {
	const base = "/v1/gateway/custom_api/conn_d"
	section := `{"type": "http", "connector": "documents", "label": "Documents", "format": "raw", "create": {"method": "POST", "path": "/new"},
		"update": {"path": "/files/{id}/{file}"}, "id": "/id", "link": "https://documents.example/{id}/view"}`
	for id, ok := range map[string]bool{"aB_9-x.1": true, "..": false, ".": false, "a/b": false, "a?b": false, "": false, strings.Repeat("a", 129): false} {
		h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) {
			json.NewEncoder(w).Encode(map[string]string{"id": id})
		},
			withArchive(t, section))
		status, resp := h.archive(archiveBody(t, nil), archiveKey)
		if !ok {
			if resp["error_code"] != "bad_provider_receipt" {
				t.Errorf("ID %q = %d %v", id, status, resp)
			}
			continue
		}
		if status != http.StatusOK || resp["provider_ref"] != id {
			t.Errorf("ID %q = %d %v", id, status, resp)
		}
		h.archive(archiveBody(t, h.withFile(id)), archiveKey+"b")
		if got := h.paths(); !slices.Equal(got, []string{base + "/new", base + "/files/" + id + "/" + fileKey}) {
			t.Errorf("paths = %v", got)
		}
	}
}

func TestArchiveConfig(t *testing.T) {
	form := `{"type": "http", "connector": "c", "label": "L", "format": "form", "create": {"path": "/a", "metadata": {"n": "{name}"}},
		"update": {"path": "/a/{id}", "metadata": {}}, "id": "/id", "link": "https://x.example/{id}"}`
	edit := func(base, old, new string) string {
		if !strings.Contains(base, old) {
			t.Fatalf("%s is not in the example", old)
		}
		return strings.Replace(base, old, new, 1)
	}
	for section, want := range map[string]string{
		form:       "",
		rawArchive: "",
		`{"type": "box", "folder_id": "123456789"}`:            "",
		`{"type": "box", "folder_id": "0"}`:                    "archive.folder_id must be",
		`{"type": "box", "folder_id": "01"}`:                   "archive.folder_id must be",
		`{"type": "box", "folder_id": "5", "label": "My Box"}`: "takes only connector, folder_id and weekly_report",
		`{"type": "box", "folder_id": "5", "connector": "-x"}`: "archive.connector must be",
		`{"type": "ftp"}`:                                                         "archive.type must be",
		edit(form, `"form"`, `"xml"`):                                             "archive.format must be",
		edit(form, `"L"`, `"L\nx"`):                                               "archive.label must be",
		edit(form, `"id": "/id",`, ``):                                            "archive.id is required",
		edit(form, `"/id"`, `"id"`):                                               "archive.id must be a JSON pointer",
		edit(form, `"{name}"`, `"{title}"`):                                       "archive.create.metadata holds the unknown placeholder {title}",
		edit(form, `"{name}"`, `"{id}"`):                                          "archive.create.metadata holds the unknown placeholder {id}",
		edit(form, `"/a/{id}"`, `"/a"`):                                           "archive.update.path must hold {id}",
		edit(form, `"/a"`, `"/a/../b"`):                                           "archive.create.path must not contain",
		edit(form, `"/a"`, `"/a?x=1"`):                                            "archive.create.path must be",
		edit(form, `{"path": "/a",`, `{"path": "/a", "method": "DELETE",`):        "archive.create.method must be",
		edit(form, `https://x.example/{id}`, `http://x.example/{id}`):             "archive.link must be",
		edit(form, `https://x.example/{id}`, `https://{id}.example/a`):            "archive.link must be",
		edit(form, `https://x.example/{id}`, `https://{id}/{id}`):                 "archive.link must be",
		edit(form, `https://x.example/{id}`, `https://x.example/?f={id}`):         "archive.link must be",
		edit(form, `https://x.example/{id}`, `https://x.example/{file}`):          "archive.link must be",
		edit(form, `https://x.example/{id}`, `https://x.example/a`):               "archive.link must be",
		edit(form, `"label"`, `"folder_link": "https://x.example/{id}", "label"`): "archive.folder_link must be",
		edit(form, `"label"`, `"check_path": "a", "label"`):                       "archive.check_path must be",
		edit(form, `"label"`, `"secret": "a", "label"`):                           "unknown field",
		edit(rawArchive, `/cases/{file}"}`, `/cases"}`):                           "archive.create.path must hold {file}",
		edit(rawArchive, `/cases/{file}"}`, `/cases/{file}", "metadata": {}}`):    "archive.create.metadata is only for",
		edit(rawArchive, `"label"`, `"conflict_id": ["/id"], "label"`):            "archive.conflict_id needs",
		edit(rawArchive, `"label"`, `"folder_id": "5", "label"`):                  "archive.folder_id is only for",
	} {
		_, err := ParseArchive([]byte(section))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s\nerror = %v, want %q", section, err, want)
		}
	}
	// The whole config checks the section too, and only then takes the name.
	cfg := testConfig()
	cfg.Channels = map[string]Channel{"archive": {Type: "http", Connector: "c", Path: "/a", Body: json.RawMessage(`{"t": "{text}"}`)}}
	if err := cfg.withDefaults().validate(); err != nil {
		t.Errorf("a channel with the name archive, without the section: %v", err)
	}
	cfg.Archive = &Archive{Type: "box"}
	err := cfg.withDefaults().validate()
	if err == nil || !strings.Contains(err.Error(), "the name archive is reserved") || !strings.Contains(err.Error(), "archive.folder_id") {
		t.Errorf("error = %v", err)
	}
}

// Box itself passes the checks that hold for every storage.
func TestBoxFitsTheSpec(t *testing.T) {
	a := boxArchive("", folderID)
	a.Type, a.FolderID = archiveHTTP, ""
	b, _ := json.Marshal(a)
	if _, err := ParseArchive(b); err != nil {
		t.Error(err)
	}
}

func proxied(c *Config, _ *deps) { c.CaseLinkBase = "http://localhost:18081/cases" }

// The messages with an archive section. Every other test of this package shows
// that nothing changes without one.
func TestMessagesLinkToBox(t *testing.T) {
	const (
		folder = "https://app.box.com/folder/123456789"
		file   = "https://app.box.com/file/77"
		local  = "http://localhost:18081/cases/NW-42"
		public = "https://nightwatch.example/cases/NW-42"
	)
	boxLines := func(link string) string {
		return "Open the case in Box: " + link + "\nSign in to Box with an account that can open it. The link grants no access.\n\n"
	}
	byChannel := func(c *Config, d *deps) {
		c.Primary = "phone"
		c.Channels = map[string]Channel{"phone": {Type: "http", Connector: "slack_bot", Path: "/send", Body: json.RawMessage(`{"text": "{text}\n{link}"}`)}}
	}
	byEmail := func(c *Config, _ *deps) { c.Primary = ProviderResend }
	for name, tc := range map[string]struct {
		opts   []option
		fileID string
		want   string
	}{
		"slack, folder": {[]option{proxied}, "", "- 2026-12-27 03:42 UTC\nOpen the case in Box: " + folder},
		"slack, file":   {[]option{proxied}, "77", "- 2026-12-27 03:42 UTC\nOpen the case in Box: " + file},
		"slack, public case page": {nil, "77", "- 2026-12-27 03:42 UTC\nOpen the case in Box: " + file +
			"\nOpen the private case for evidence: " + public},
		"channel":                   {[]option{proxied, byChannel}, "77", file},
		"channel, public case page": {[]option{byChannel}, "77", public},
		"email": {[]option{proxied, byEmail}, "", "- 2026-12-27 03:42 UTC\n\n" + boxLines(folder) +
			"To act on the case, open the private case, on the computer that runs the operator proxy: " + local +
			"\nThe link needs operator sign-in. It carries no credential."},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, func(n int, c gatewayCall, w http.ResponseWriter) {
				if strings.HasSuffix(c.path, "/emails") {
					resendOK(n, c, w)
					return
				}
				slackOK(n, c, w)
			}, append(tc.opts, withBox)...)
			if tc.fileID != "" {
				tc.fileID = h.svc.archiveHandle("NW-42", tc.fileID)
			}
			body := pageBody(t, func(m map[string]any) {
				m["case_link"], m["archive"] = strings.TrimSuffix(h.cfg.CaseLinkBase, "/")+"/NW-42", map[string]string{"handle": tc.fileID}
			})
			if status, resp := h.deliver(body, "k"); status != http.StatusOK {
				t.Fatalf("status = %d %v", status, resp)
			}
			var got struct {
				Text string `json:"text"`
			}
			json.Unmarshal(h.gateway.recorded()[0].body, &got)
			if !strings.HasSuffix(got.Text, tc.want) {
				t.Errorf("text =\n%s\nwant the end\n%s", got.Text, tc.want)
			}
		})
	}

	h := newHarness(t, resendOK, withBox)
	h.export(exportBody(t, func(m map[string]any) { m["archive"] = map[string]string{"handle": h.svc.archiveHandle("NW-42", "77")} }), exportKey)
	want := strings.Replace(caseFileText, "Open the private case", boxLines(file)+"To act on the case, open the private case", 1)
	if got := readEmail(t, h.gateway.recorded()[0]).Text; got != want {
		t.Errorf("case file email =\n%s\nwant\n%s", got, want)
	}
}

// A handle is good for one case, one file and one place. With any other one
// the case counts as one without a file: an upload makes a new file, and an
// alert links to the folder.
func TestArchiveHandleOfAnotherFile(t *testing.T) {
	h := newHarness(t, func(_ int, c gatewayCall, w http.ResponseWriter) {
		if strings.HasSuffix(c.path, "/emails") {
			io.WriteString(w, `{"id": "`+emailID+`"}`)
			return
		}
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, stored("78"))
	}, withBox, func(c *Config, _ *deps) { c.Primary = ProviderResend })
	good := h.svc.archiveHandle("NW-66", "77")
	mac, _, _ := strings.Cut(good, ".")
	recipients := keyedDigest(h.svc.recipientKey, "nightwatch recipient version 1\n", []byte("77"))
	bad := map[string]string{"a bare ID": "77", "no MAC": ".77", "another file": mac + ".999", "another case": h.svc.archiveHandle("NW-67", "77"),
		"a path": mac + ".../7", "dots": mac + "...", "a recipient version": recipients + ".77", "nothing after": good + "0"}
	other := *h.svc.archive
	h.svc.archive = &other
	other.FolderID, other.Create = "5", boxArchive("", "5").Create
	bad["another folder"] = h.svc.archiveHandle("NW-66", "77")
	other = boxArchive("", folderID)
	other.Link = "https://documents.example/{id}"
	bad["another storage"] = h.svc.archiveHandle("NW-66", "77")
	other = boxArchive("", folderID)
	other.Label = "Files"
	if h.svc.archiveHandle("NW-66", "77") != good {
		t.Error("a new label alone changes the handle")
	}
	other = boxArchive("", folderID)

	n := 0
	for name, handle := range bad {
		n++
		status, resp := h.archive(archiveBody(t, func(m map[string]any) { m["handle"] = handle }), fmt.Sprint("upload", n))
		if status != http.StatusOK || resp["handle"] != h.svc.archiveHandle("NW-66", "78") {
			t.Errorf("%s: upload = %d %v", name, status, resp)
		}
		h.deliver(pageBody(t, func(m map[string]any) {
			m["case_id"], m["case_link"], m["archive"] = "NW-66", "https://nightwatch.example/cases/NW-66", map[string]string{"handle": handle}
		}), fmt.Sprint("page", n))
	}
	calls := h.gateway.recorded()
	if len(calls) != 2*len(bad) {
		t.Fatalf("calls = %v", h.paths())
	}
	for _, c := range calls {
		var mail sentEmail
		if json.Unmarshal(c.body, &mail); strings.HasSuffix(c.path, "/emails") && !strings.Contains(mail.Text, "https://app.box.com/folder/"+folderID+"\n") ||
			!strings.HasSuffix(c.path, "/emails") && c.path != newFile {
			t.Errorf("call to %s with the text %q", c.path, mail.Text)
		}
	}
}

// The handle stays good after a restart, and a new key makes it bad.
func TestArchiveHandleNeedsTheKey(t *testing.T) {
	h := newHarness(t, script(t), withBox)
	handle := h.svc.archiveHandle("NW-66", "77")
	h.restart()
	if id := h.svc.openArchiveHandle("NW-66", handle); id != "77" {
		t.Errorf("after a restart = %q", id)
	}
	h.svc.recipientKey = make([]byte, recipientKeySize)
	if id := h.svc.openArchiveHandle("NW-66", handle); id != "" {
		t.Errorf("with another key = %q", id)
	}
}

// Two uploads of one case never run at once, so the older one cannot land
// last.
func TestArchiveOneUploadPerCase(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	h := newHarness(t, func(n int, _ gatewayCall, w http.ResponseWriter) {
		if n == 1 {
			close(started)
			<-release
		}
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, stored("77"))
	}, withBox)
	h.clock.Advance(time.Second)
	done := make(chan int)
	first := archiveBody(t, nil)
	go func() {
		status, _ := h.request(routeArchive, first, "first", h.signer)
		done <- status
	}()
	<-started
	if status, resp := h.request(routeArchive, first, "second", h.signer); status != http.StatusConflict || resp["error_code"] != "in_progress" {
		t.Errorf("second upload = %d %v", status, resp)
	}
	close(release)
	if status := <-done; status != http.StatusOK {
		t.Errorf("first upload = %d", status)
	}
	if status, _ := h.archive(first, "second"); status != http.StatusOK {
		t.Errorf("upload after the first = %d", status)
	}
}

// The text stays as it was in each of these: the detector asks for no link,
// the archive is gone, or the storage has no address for its folder.
func TestMessagesWithoutAnArchiveLink(t *testing.T) {
	want := "\n\nOpen the private case for evidence: https://nightwatch.example/cases/NW-42\nThe link needs operator sign-in. It carries no credential."
	byEmail := func(c *Config, _ *deps) { c.Primary = ProviderResend }
	for name, tc := range map[string]struct {
		opts    []option
		archive any
	}{
		"not asked":      {[]option{withBox}, nil},
		"no section":     {nil, map[string]string{"handle": "x.77"}},
		"no folder link": {[]option{withArchive(t, rawArchive)}, map[string]string{}},
	} {
		h := newHarness(t, resendOK, append(tc.opts, byEmail)...)
		h.deliver(pageBody(t, func(m map[string]any) { m["archive"] = tc.archive }), "k")
		var got sentEmail
		json.Unmarshal(h.gateway.recorded()[0].body, &got)
		if !strings.HasSuffix(got.Text, want) || strings.Contains(got.Text, "Sign in to") {
			t.Errorf("%s: text =\n%s", name, got.Text)
		}
	}
}

// The weekly report is the one subject beside the cases. A case can never
// reach its file, and the report can never reach the file of a case.
func TestArchiveWeeklyReport(t *testing.T) {
	const name, file = "Nightwatch weekly report 3f9a2c1b.pdf", "weekly-report-3f9a2c1b.pdf"
	report := func(m map[string]any) { m["subject"], m["name"], m["file"] = "weekly-report", name, file }
	with := func(changes ...any) func(map[string]any) {
		return func(m map[string]any) {
			report(m)
			for i := 0; i < len(changes); i += 2 {
				m[changes[i].(string)] = changes[i+1]
			}
		}
	}
	h := newHarness(t, script(t, boxAnswer{newFile, 201, stored("77")}, boxAnswer{version77, 201, stored("77")},
		boxAnswer{newFile, 201, stored("78")}, boxAnswer{newFile, 201, stored("79")}), withBox)
	_, resp := h.archive(archiveBody(t, report), "r1")
	handle, _ := resp["handle"].(string)
	if handle != h.svc.archiveHandle("weekly-report", "77") {
		t.Fatalf("first report = %v", resp)
	}
	if status, resp := h.archive(archiveBody(t, with("handle", handle)), "r2"); status != http.StatusOK || resp["handle"] != handle {
		t.Errorf("second report = %d %v", status, resp)
	}
	// Each side counts the other one's handle as no file.
	if _, resp := h.archive(archiveBody(t, func(m map[string]any) { m["handle"] = handle }), "c1"); resp["provider_ref"] != "78" {
		t.Errorf("a case with the report's handle = %v", resp)
	}
	if _, resp := h.archive(archiveBody(t, with("handle", h.svc.archiveHandle("NW-66", "78"))), "r3"); resp["provider_ref"] != "79" {
		t.Errorf("the report with a case's handle = %v", resp)
	}
	for what, change := range map[string]func(map[string]any){
		"a case's name":    with("name", archiveName),
		"no installation":  with("name", "Nightwatch weekly report.pdf"),
		"another key":      with("file", "weekly-report-00000000.pdf"),
		"a case's key":     with("file", fileKey),
		"a case, its name": func(m map[string]any) { m["name"] = name },
		"a case, its key":  func(m map[string]any) { m["file"] = file },
		"another subject":  with("subject", "monthly-report"),
	} {
		if status, resp := h.archive(archiveBody(t, change), "x"); status != http.StatusUnprocessableEntity {
			t.Errorf("%s = %d %v", what, status, resp)
		}
	}

	h = newHarness(t, script(t, boxAnswer{"/v1/gateway/custom_api/conn_d/cases/" + file, 200, ""}), withArchive(t, rawArchive))
	if status, resp := h.archive(archiveBody(t, report), "r1"); status != http.StatusOK || resp["link"] != "https://documents.example/cases/"+file {
		t.Errorf("raw report = %d %v", status, resp)
	}
}

func TestArchiveWeeklySetting(t *testing.T) {
	for section, want := range map[string]bool{
		`{"type": "box", "folder_id": "5"}`:                         true,
		`{"type": "box", "folder_id": "5", "weekly_report": true}`:  true,
		`{"type": "box", "folder_id": "5", "weekly_report": false}`: false,
		edited(rawArchive, `"weekly_report": false`):                false,
	} {
		a, err := ParseArchive([]byte(section))
		if err != nil || a.ReportsWeekly() != want {
			t.Errorf("%s = %v, %v", section, a.ReportsWeekly(), err)
		}
	}
	five, six := boxArchive("", "5"), boxArchive("", "6")
	renamed := five
	renamed.Label = "Files"
	if five.Place() == six.Place() || five.Place() != renamed.Place() || len(five.Place()) != 16 {
		t.Errorf("places = %s, %s and %s", five.Place(), six.Place(), renamed.Place())
	}
}

func edited(section, more string) string {
	return strings.Replace(section, `"type"`, more+`, "type"`, 1)
}
