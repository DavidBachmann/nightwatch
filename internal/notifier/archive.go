package notifier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/notify"
)

const (
	routeArchive = "/v1/archive"
	// maxArchiveName bounds a file name in characters.
	maxArchiveName = 160
	archivedType   = "application/pdf"
)

// archiveFileKey is the form of {file}. The path and the link hold it as it
// is.
var archiveFileKey = regexp.MustCompile(`^NW-[1-9][0-9]{0,17}-[0-9]{8}T[0-9]{4}\.pdf$`)

// weeklySubject is the one subject beside the cases. weeklyName is the
// report's name: it holds the start of the installation ID, so the reports
// of two installations never share a file. No case file has such a name.
const weeklySubject = "weekly-report"

var weeklyName = regexp.MustCompile(`^Nightwatch weekly report ([0-9a-f]{8})\.pdf$`)

// archiveLink is what a message shows about the case's copy in the archive.
type archiveLink struct{ Label, URL string }

// archiveRef is the archive part of a page or a case file. Handle is empty
// for a case whose file the detector does not know yet.
type archiveRef struct {
	Handle string `json:"handle"`
}

// archiveLink returns the link that a message shows: the case's file when
// the handle is good, else the folder. It is nil when the detector asks for
// none, without an archive, and without a known address.
func (s *service) archiveLink(caseID string, r *archiveRef) *archiveLink {
	if r == nil || s.archive == nil {
		return nil
	}
	l := &archiveLink{Label: s.archive.Label, URL: s.archive.FolderLink}
	if id := s.openArchiveHandle(caseID, r.Handle); id != "" {
		l.URL = s.archive.fileLink(id)
	}
	if l.URL == "" {
		return nil
	}
	return l
}

// archiveID keeps an ID safe in a path and in a link. It comes from the
// storage's answer, so it is untrusted.
var archiveID = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func validArchiveID(id string) bool { return archiveID.MatchString(id) && id != "." && id != ".." }

// archiveHandle names a file to the detector: a MAC, a dot and the file's
// ID. The MAC covers the subject and the place of the archive. So the
// detector can name only a file that this service stored for the same case,
// or for the weekly report, in the same place, although the connector can
// reach every file of the account.
func (s *service) archiveHandle(subject, id string) string {
	b, _ := json.Marshal([]string{subject, id, s.archive.Place()})
	return keyedDigest(s.recipientKey, "nightwatch archive handle 1\n", b) + "." + id
}

// openArchiveHandle returns the file's ID, or "" for a handle that is not
// good here, such as one from before a change of the folder. The subject
// then counts as one without a file.
func (s *service) openArchiveHandle(subject, handle string) string {
	_, id, _ := strings.Cut(handle, ".")
	if !validArchiveID(id) || !hmac.Equal([]byte(handle), []byte(s.archiveHandle(subject, id))) {
		return ""
	}
	return id
}

func (a Archive) fileLink(id string) string { return strings.ReplaceAll(a.Link, "{id}", id) }

// archiveRequest is the body of POST /v1/archive. Handle is empty for the
// first upload of a subject. Nothing in a request can choose a folder.
type archiveRequest struct {
	// Subject is a case ID or weeklySubject.
	Subject string `json:"subject"`
	// Name is the file's name for people, and File its safe key.
	Name          string `json:"name"`
	File          string `json:"file"`
	Handle        string `json:"handle"`
	ContentBase64 string `json:"content_base64"`
}

// handleArchive stores the file of a case in the archive. Its receipt holds
// the handle of the file and the link that opens it.
func (s *service) handleArchive(w http.ResponseWriter, r *http.Request) {
	if !s.precheck(w, r, routeArchive) {
		return
	}
	body, ok := s.readBody(w, r, routeArchive, maxExportBody)
	if !ok {
		return
	}
	if !s.authenticate(w, r, routeArchive, body) {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if !validIdempotencyKey(key) {
		s.reject(w, routeArchive, http.StatusBadRequest, "invalid_idempotency_key")
		return
	}
	var req archiveRequest
	if err := json.Unmarshal(body, &req); err != nil {
		s.reject(w, routeArchive, http.StatusBadRequest, "invalid_json")
		return
	}
	content, status, code := validateArchive(req)
	if code != "" {
		s.reject(w, routeArchive, status, code)
		return
	}
	if s.archive == nil {
		s.log.Error("the upload needs the archive section in the notifier config", "route", routeArchive)
		writeJSON(w, http.StatusServiceUnavailable, rejectedResponse{Status: "unavailable", Provider: ProviderArchive, ErrorCode: "archive_not_configured"})
		return
	}
	attrs := []any{"subject", req.Subject, "bytes", len(content)}
	// A slow upload that ends after a newer one would put the old state on
	// top. The detector tries again soon.
	if _, busy := s.archiving.LoadOrStore(req.Subject, true); busy {
		s.reject(w, routeArchive, http.StatusConflict, "in_progress")
		return
	}
	defer s.archiving.Delete(req.Subject)
	s.sendOnce(w, r, sendRequest{route: routeArchive, noun: "archive file", key: key, to: ProviderArchive, attrs: attrs, receipt: func(r *acceptedResponse) {
		r.Handle, r.Link = s.archiveHandle(req.Subject, r.ProviderRef), s.archive.fileLink(r.ProviderRef)
	}},
		func(base string) (string, error) {
			// One deadline covers all calls of an upload, because the write
			// timeout of the server allows for one provider timeout.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), s.providerTimeout)
			defer cancel()
			id, err := s.store(ctx, base, *s.archive, req, content)
			var pe *providerError
			if errors.As(err, &pe) && pe.status == http.StatusUnauthorized {
				pe.code = notify.CodeConnectAgain
				s.log.Error("the storage refused the connector's sign-in: connect "+s.archive.Label+" again in the Sprites dashboard", attrs...)
			}
			return id, err
		})
}

func validateArchive(req archiveRequest) (content []byte, status int, code string) {
	if req.Subject == weeklySubject {
		// Both names end in the same installation.
		name := weeklyName.FindStringSubmatch(req.Name)
		if name == nil || req.File != weeklySubject+"-"+name[1]+".pdf" {
			return nil, http.StatusUnprocessableEntity, "invalid_name"
		}
		return decodeContent(req.ContentBase64)
	}
	switch {
	case !caseIDPattern.MatchString(req.Subject):
		return nil, http.StatusUnprocessableEntity, "invalid_subject"
	case !validArchiveName(req.Subject, req.Name):
		return nil, http.StatusUnprocessableEntity, "invalid_name"
	case !archiveFileKey.MatchString(req.File) || !strings.HasPrefix(req.File, req.Subject+"-"):
		return nil, http.StatusUnprocessableEntity, "invalid_file"
	}
	return decodeContent(req.ContentBase64)
}

// validArchiveName accepts the name of a PDF that starts with its case ID.
// A name conflict makes the notifier write to the file that has the name,
// so a name can reach only a file of the same case.
func validArchiveName(caseID, name string) bool {
	return utf8.ValidString(name) && utf8.RuneCountInString(name) <= maxArchiveName &&
		strings.HasPrefix(name, caseID+" ") && strings.HasSuffix(name, ".pdf") &&
		!strings.ContainsFunc(name, func(r rune) bool {
			return r == '/' || r == '\\' || unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co) || noncharacter(r)
		})
}

// decodeContent decodes a file of at most maxExportContent bytes.
func decodeContent(encoded string) (content []byte, status int, code string) {
	// The encoded length check skips decoding a large body. It lets up to
	// two extra bytes through, so the decoded length is checked too.
	if len(encoded) > base64.StdEncoding.EncodedLen(maxExportContent) {
		return nil, http.StatusRequestEntityTooLarge, "content_too_large"
	}
	content, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(content) == 0 {
		return nil, http.StatusUnprocessableEntity, "invalid_content"
	}
	if len(content) > maxExportContent {
		return nil, http.StatusRequestEntityTooLarge, "content_too_large"
	}
	return content, 0, ""
}

// store saves content as a new version of the request's file, or as a new
// file when the request names none or the storage no longer has it. It
// returns the file's ID. A connector can often do more than this. store
// must never delete or share anything.
func (s *service) store(ctx context.Context, base string, a Archive, req archiveRequest, content []byte) (string, error) {
	fileID := s.openArchiveHandle(req.Subject, req.Handle)
	if fileID != "" && a.Update != nil {
		resp, err := s.storeCall(ctx, base, a, *a.Update, req, fileID, content)
		if err != nil {
			return "", err
		}
		if resp.status != http.StatusNotFound {
			return fileID, a.failure(resp)
		}
	}
	resp, err := s.storeCall(ctx, base, a, *a.Create, req, "", content)
	if err != nil {
		return "", err
	}
	if resp.status == http.StatusConflict {
		// An earlier upload whose answer got lost can have left the file.
		for _, pointer := range a.ConflictID {
			if fileID = textAt(resp.body, pointer); !validArchiveID(fileID) {
				continue
			}
			if resp, err = s.storeCall(ctx, base, a, *a.Update, req, fileID, content); err != nil {
				return "", err
			}
			return fileID, a.failure(resp)
		}
	}
	if err := a.failure(resp); err != nil {
		return "", err
	}
	if a.ID == "" {
		return req.File, nil
	}
	id := textAt(resp.body, a.ID)
	if !validArchiveID(id) {
		return "", &providerError{code: "bad_provider_receipt"}
	}
	return id, nil
}

// failure returns the error of an answer, or nil for a success.
func (a Archive) failure(resp providerResponse) error {
	if resp.status/100 == 2 {
		return nil
	}
	code := ""
	if a.ErrorCode != "" {
		code = errorCode(textAt(resp.body, a.ErrorCode))
	}
	if code == "" && resp.status == http.StatusConflict && len(a.ConflictID) > 0 {
		code = "item_name_in_use"
	}
	return httpFailure(resp.status, code)
}

func (s *service) storeCall(ctx context.Context, base string, a Archive, c ArchiveCall, req archiveRequest, fileID string, content []byte) (providerResponse, error) {
	fill := strings.NewReplacer("{name}", req.Name, "{file}", req.File, "{id}", fileID)
	body, contentType := content, archivedType
	if a.Format == formatForm {
		var err error
		if body, contentType, err = a.form(c, fill, req.File, content); err != nil {
			return providerResponse{}, err
		}
	}
	return s.call(ctx, c.Method, base+fill.Replace(c.Path), contentType, body, nil, maxProviderResponse)
}

// form builds the multipart form. The metadata goes first, because a
// storage such as Box refuses it after the file.
func (a Archive) form(c ArchiveCall, fill *strings.Replacer, file string, content []byte) (body []byte, contentType string, err error) {
	template, err := decodeJSON(c.Metadata)
	if err != nil {
		return nil, "", err
	}
	metadata, err := json.Marshal(mapStrings(template, fill.Replace))
	if err != nil {
		return nil, "", err
	}
	var b bytes.Buffer
	form := multipart.NewWriter(&b)
	if err := form.WriteField(a.MetadataPart, string(metadata)); err != nil {
		return nil, "", err
	}
	part, err := form.CreateFormFile(a.FilePart, file)
	if err != nil {
		return nil, "", err
	}
	if _, err := part.Write(content); err != nil {
		return nil, "", err
	}
	if err := form.Close(); err != nil {
		return nil, "", err
	}
	return b.Bytes(), form.FormDataContentType(), nil
}
