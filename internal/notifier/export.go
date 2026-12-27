package notifier

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	routeExport      = "/v1/export"
	maxExportContent = 1 << 20
	// maxExportBody fits the base64 form of maxExportContent and the other
	// fields.
	maxExportBody   = 1536 << 10
	maxFileName     = 255
	maxContentType  = 255
	boxConflictCode = "item_name_in_use"
)

// exportRequest is the body of POST /v1/export.
type exportRequest struct {
	CaseID        string `json:"case_id"`
	FileName      string `json:"file_name"`
	ContentType   string `json:"content_type"`
	ContentBase64 string `json:"content_base64"`
}

// export holds a validated export.
type export struct {
	caseID      string
	fileName    string
	contentType string
	content     []byte
}

func (s *service) handleExport(w http.ResponseWriter, r *http.Request) {
	if !s.precheck(w, r, routeExport) {
		return
	}
	body, ok := s.readBody(w, r, routeExport, maxExportBody)
	if !ok {
		return
	}
	if !s.authenticate(w, r, routeExport, body) {
		return
	}
	var req exportRequest
	if err := json.Unmarshal(body, &req); err != nil {
		s.reject(w, routeExport, http.StatusBadRequest, "invalid_json")
		return
	}
	e, status, code := validateExport(req)
	if code != "" {
		s.reject(w, routeExport, status, code)
		return
	}

	attrs := []any{"case_id", e.caseID, "bytes", len(e.content), "provider", ProviderBox}
	base, err := s.gatewayBase(r.Context(), ProviderBox)
	if err != nil {
		s.unavailable(w, routeExport, ProviderBox, err)
		return
	}
	ref, err := s.uploadBox(r.Context(), base, e)
	if err != nil {
		var pe *providerError
		if !errors.As(err, &pe) {
			pe = &providerError{code: "internal_error", retryable: true}
		}
		s.log.Warn("export failed", append(attrs, "error_code", pe.code, "retryable", pe.retryable)...)
		if refusedByGateway(pe.status) {
			s.markStale(ProviderBox, pe.status)
		}
		writeJSON(w, http.StatusBadGateway, failedResponse{Status: "failed", Provider: ProviderBox, ErrorCode: pe.code, Retryable: pe.retryable})
		return
	}
	s.log.Info("export accepted by provider", append(attrs, "provider_ref", ref)...)
	writeJSON(w, http.StatusOK, acceptedResponse{Status: "accepted", Provider: ProviderBox, ProviderRef: ref})
}

// validateExport checks every field. On failure it returns the status and a
// fixed error code that names the bad field.
func validateExport(req exportRequest) (export, int, string) {
	if !caseIDPattern.MatchString(req.CaseID) {
		return export{}, http.StatusUnprocessableEntity, "invalid_case_id"
	}
	if !validFileName(req.FileName) {
		return export{}, http.StatusUnprocessableEntity, "invalid_file_name"
	}
	contentType := ""
	if len(req.ContentType) <= maxContentType {
		if mt, params, err := mime.ParseMediaType(req.ContentType); err == nil {
			// Writing the parsed form keeps request text out of the part
			// header.
			contentType = mime.FormatMediaType(mt, params)
		}
	}
	if contentType == "" {
		return export{}, http.StatusUnprocessableEntity, "invalid_content_type"
	}
	// The encoded length check skips decoding a large body. It lets up to
	// two extra bytes through, so the decoded length is checked too.
	if len(req.ContentBase64) > base64.StdEncoding.EncodedLen(maxExportContent) {
		return export{}, http.StatusRequestEntityTooLarge, "content_too_large"
	}
	content, err := base64.StdEncoding.Strict().DecodeString(req.ContentBase64)
	if err != nil || len(content) == 0 {
		return export{}, http.StatusUnprocessableEntity, "invalid_content"
	}
	if len(content) > maxExportContent {
		return export{}, http.StatusRequestEntityTooLarge, "content_too_large"
	}
	return export{caseID: req.CaseID, fileName: req.FileName, contentType: contentType, content: content}, 0, ""
}

// validFileName accepts a name that Box can store as it is: 1 to 255 bytes of
// UTF-8 without control characters, slashes, or leading or trailing spaces.
func validFileName(name string) bool {
	if name == "" || len(name) > maxFileName || !utf8.ValidString(name) ||
		name == "." || name == ".." || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if r == '/' || r == '\\' || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

type boxParent struct {
	ID string `json:"id"`
}

type boxAttributes struct {
	Name   string     `json:"name"`
	Parent *boxParent `json:"parent,omitempty"`
}

type boxItem struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type boxFiles struct {
	Entries []boxItem `json:"entries"`
}

type boxError struct {
	Code        string `json:"code"`
	ContextInfo struct {
		// Box documents conflicts as an array, but upload conflicts arrive
		// as one object, so both forms are read.
		Conflicts json.RawMessage `json:"conflicts"`
	} `json:"context_info"`
}

// uploadBox uploads e to the configured folder and returns the file ID. When
// a file of that name exists, it uploads a new version of that file.
func (s *service) uploadBox(ctx context.Context, base string, e export) (string, error) {
	attributes := boxAttributes{Name: e.fileName, Parent: &boxParent{ID: s.cfg.Box.FolderID}}
	resp, err := s.postBoxFile(ctx, base+s.cfg.Box.UploadPath, attributes, e)
	if err != nil {
		return "", err
	}
	if resp.status/100 == 2 {
		return boxFileID(resp.body)
	}
	var be boxError
	json.Unmarshal(resp.body, &be)
	code := errorCode(be.Code)
	if resp.status != http.StatusConflict || code != boxConflictCode {
		return "", httpFailure(resp.status, code)
	}
	fileID := conflictingFileID(be.ContextInfo.Conflicts)
	if fileID == "" {
		// A folder of that name, or a conflict without an ID.
		return "", &providerError{code: boxConflictCode, retryable: false}
	}

	path := strings.Replace(s.cfg.Box.VersionPath, fileIDPlaceholder, fileID, 1)
	resp, err = s.postBoxFile(ctx, base+path, boxAttributes{Name: e.fileName}, e)
	if err != nil {
		return "", err
	}
	if resp.status/100 == 2 {
		return boxFileID(resp.body)
	}
	be = boxError{}
	json.Unmarshal(resp.body, &be)
	return "", httpFailure(resp.status, errorCode(be.Code))
}

// postBoxFile sends the multipart body that Box expects: the attributes
// part first, then the file part.
func (s *service) postBoxFile(ctx context.Context, url string, attributes boxAttributes, e export) (providerResponse, error) {
	attrJSON, err := json.Marshal(attributes)
	if err != nil {
		return providerResponse{}, err
	}
	disposition := mime.FormatMediaType("form-data", map[string]string{"name": "file", "filename": e.fileName})
	if disposition == "" {
		return providerResponse{}, errors.New("file name does not fit a part header")
	}
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	if err := mw.WriteField("attributes", string(attrJSON)); err != nil {
		return providerResponse{}, err
	}
	part, err := mw.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {disposition},
		"Content-Type":        {e.contentType},
	})
	if err != nil {
		return providerResponse{}, err
	}
	if _, err := part.Write(e.content); err != nil {
		return providerResponse{}, err
	}
	if err := mw.Close(); err != nil {
		return providerResponse{}, err
	}
	return s.post(ctx, url, mw.FormDataContentType(), b.Bytes(), nil)
}

// conflictingFileID returns the ID of the conflicting file, or "" when the
// conflict is not one file.
func conflictingFileID(raw json.RawMessage) string {
	var items []boxItem
	if err := json.Unmarshal(raw, &items); err != nil {
		var one boxItem
		if err := json.Unmarshal(raw, &one); err != nil {
			return ""
		}
		items = []boxItem{one}
	}
	for _, it := range items {
		if it.Type == "file" && boxID.MatchString(it.ID) {
			return it.ID
		}
	}
	return ""
}

func boxFileID(body []byte) (string, error) {
	var files boxFiles
	if err := json.Unmarshal(body, &files); err != nil || len(files.Entries) == 0 || !boxID.MatchString(files.Entries[0].ID) {
		// Box stored the file but the receipt is unusable. A retry makes a
		// new version, which does no harm.
		return "", &providerError{code: "bad_provider_receipt", retryable: true}
	}
	return files.Entries[0].ID, nil
}
