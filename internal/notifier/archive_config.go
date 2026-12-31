package notifier

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/notify"
)

// Archive describes a document storage that keeps one PDF for each case.
// The archive has one upload path. The type box only fills in the same
// settings; see boxArchive.
type Archive struct {
	// Type is "box", or "http" for any other storage.
	Type string `json:"type"`
	// Connector is the lookup name for `sprite-env connectors find`.
	Connector string `json:"connector,omitempty"`
	// FolderID is for box only: the number at the end of the folder's
	// address.
	FolderID string `json:"folder_id,omitempty"`
	// WeeklyReport is false to keep only the case files. Without it, the
	// archive also holds one weekly report.
	WeeklyReport *bool `json:"weekly_report,omitempty"`

	// Every setting below is for http only.

	// Label names the storage in messages and on the case page.
	Label string `json:"label,omitempty"`
	// Format is "form" for a multipart form with a metadata part before the
	// file part, or "raw" for the PDF as the request body.
	Format       string `json:"format,omitempty"`
	MetadataPart string `json:"metadata_part,omitempty"`
	FilePart     string `json:"file_part,omitempty"`
	// Create stores a new file. Update stores a new version of the file
	// {id}. Without Update, Create also replaces the file.
	Create *ArchiveCall `json:"create,omitempty"`
	Update *ArchiveCall `json:"update,omitempty"`
	// ID, ConflictID and ErrorCode are JSON pointers: to the file's ID in
	// the answer of a create, to the ID of the file that already has the
	// name in an answer 409, the first match counts, and to a short error
	// code. Without ID, {file} is the ID.
	ID         string   `json:"id,omitempty"`
	ConflictID []string `json:"conflict_id,omitempty"`
	ErrorCode  string   `json:"error_code,omitempty"`
	// Link opens a file in a browser, and FolderLink the place of all files.
	Link       string `json:"link,omitempty"`
	FolderLink string `json:"folder_link,omitempty"`
	// CheckPath is a path that answers a GET with 200 and changes nothing.
	// Only nightwatch doctor calls it.
	CheckPath string `json:"check_path,omitempty"`
}

// ArchiveCall is one request to the storage. Path may hold {file} and, in
// an update, {id}. Metadata is the JSON object of a form's metadata part.
// Its strings may hold {name}, {file} and, in an update, {id}.
type ArchiveCall struct {
	Method   string          `json:"method,omitempty"`
	Path     string          `json:"path"`
	Metadata json.RawMessage `json:"metadata,omitempty"`
}

const (
	archiveBox  = "box"
	archiveHTTP = "http"
	formatForm  = "form"
	formatRaw   = "raw"
)

var (
	boxFolderID  = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	archiveLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9 ._-]{0,30}[A-Za-z0-9])?$`)
	formPart     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// ValidBoxFolder reports whether id names a folder of a Box account. It
// refuses 0, which is the root of the account.
func ValidBoxFolder(id string) bool { return boxFolderID.MatchString(id) }

// boxArchive describes Box. The connector reaches the whole account, so the
// create call names the one folder. An upload whose answer got lost leaves
// a file, and the next one gets 409 with that file: Box documents a list
// there and answers uploads with one object.
func boxArchive(connector, folder string) Archive {
	return Archive{
		Type: archiveBox, Connector: orDefault(connector, archiveBox), FolderID: folder, Label: "Box",
		Format: formatForm, MetadataPart: "attributes", FilePart: "file",
		Create:     &ArchiveCall{Method: http.MethodPost, Path: "/upload/files/content", Metadata: json.RawMessage(`{"name": "{name}", "parent": {"id": "` + folder + `"}}`)},
		Update:     &ArchiveCall{Method: http.MethodPost, Path: "/upload/files/{id}/content", Metadata: json.RawMessage(`{"name": "{name}"}`)},
		ID:         "/entries/0/id",
		ConflictID: []string{"/context_info/conflicts/id", "/context_info/conflicts/0/id"},
		ErrorCode:  "/code",
		Link:       "https://app.box.com/file/{id}",
		FolderLink: "https://app.box.com/folder/" + folder,
		CheckPath:  "/2.0/folders/" + folder,
	}
}

// Resolved returns the archive with every setting filled in: the preset of
// box, or the defaults of http.
func (a Archive) Resolved() Archive {
	if a.Type == archiveBox {
		box := boxArchive(a.Connector, a.FolderID)
		box.WeeklyReport = a.WeeklyReport
		return box
	}
	method := http.MethodPost
	if a.Format == formatRaw {
		method = http.MethodPut
	}
	for _, c := range []**ArchiveCall{&a.Create, &a.Update} {
		if *c != nil {
			call := **c
			call.Method = orDefault(call.Method, method)
			*c = &call
		}
	}
	if a.Format == formatForm {
		a.MetadataPart, a.FilePart = orDefault(a.MetadataPart, "metadata"), orDefault(a.FilePart, "file")
	}
	if a.ID == "" {
		a.Link = strings.ReplaceAll(a.Link, "{file}", "{id}")
	}
	return a
}

// ParseArchive reads the archive section of a notifier config, checks it and
// returns it with every setting filled in.
func ParseArchive(data []byte) (Archive, error) {
	var a Archive
	if err := decodeStrict(data, &a); err != nil {
		return Archive{}, fmt.Errorf("archive: %w", err)
	}
	var problems []error
	checkArchive(func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }, a)
	return a.Resolved(), errors.Join(problems...)
}

func checkArchive(add func(string, ...any), a Archive) {
	switch a.Type {
	case archiveBox:
		if !ValidBoxFolder(a.FolderID) {
			add("archive.folder_id must be the number at the end of the folder's address in Box, and not 0, which is the whole account")
			return
		}
		own, _ := json.Marshal(a)
		allowed, _ := json.Marshal(Archive{Type: a.Type, Connector: a.Connector, FolderID: a.FolderID, WeeklyReport: a.WeeklyReport})
		if string(own) != string(allowed) {
			add("archive: the type box takes only connector, folder_id and weekly_report")
			return
		}
	case archiveHTTP:
		if a.FolderID != "" {
			add("archive.folder_id is only for the type box")
		}
	default:
		add("archive.type must be %q or %q", archiveBox, archiveHTTP)
		return
	}
	a = a.Resolved()
	checkConnector(add, "archive", a.Connector)
	if !archiveLabel.MatchString(a.Label) {
		add("archive.label must be 1 to 32 letters, digits, spaces and ._- that start and end with a letter or digit")
	}
	form := a.Format == formatForm
	switch a.Format {
	case formatForm:
		if !formPart.MatchString(a.MetadataPart) || !formPart.MatchString(a.FilePart) || a.MetadataPart == a.FilePart {
			add("archive.metadata_part and archive.file_part must be two different names of letters, digits, - and _")
		}
		if a.Update == nil {
			add("archive.update is required for the format form")
		}
		if a.ID == "" {
			add("archive.id is required for the format form")
		}
	case formatRaw:
		if a.MetadataPart+a.FilePart != "" {
			add("archive.metadata_part and archive.file_part are only for the format form")
		}
	default:
		add("archive.format must be %q or %q", formatForm, formatRaw)
	}
	if a.Create == nil {
		add("archive.create is required")
	} else {
		checkArchiveCall(add, "archive.create", *a.Create, form, "{file}")
		if !form && a.ID == "" && !strings.Contains(a.Create.Path, "{file}") {
			add("archive.create.path must hold {file}, or archive.id must point to the ID in the answer")
		}
	}
	if a.Update != nil {
		checkArchiveCall(add, "archive.update", *a.Update, form, "{file}", "{id}")
		if !strings.Contains(a.Update.Path, "{id}") {
			add("archive.update.path must hold {id}")
		}
	}
	if len(a.ConflictID) > 0 && a.Update == nil {
		add("archive.conflict_id needs archive.update")
	}
	pointers := append([]string{a.ID, a.ErrorCode}, a.ConflictID...)
	for i, name := range append([]string{"id", "error_code"}, slices.Repeat([]string{"conflict_id"}, len(a.ConflictID))...) {
		if p := pointers[i]; (p != "" || name == "conflict_id") && !validPointer(p) {
			add("archive.%s must be a JSON pointer such as /entries/0/id", name)
		}
	}
	if !validArchiveLink(a.Link, true) {
		add("archive.link must be an https URL with {id} in its path, or with {file} when archive.id is empty")
	}
	if a.FolderLink != "" && !validArchiveLink(a.FolderLink, false) {
		add("archive.folder_link must be an https URL without a placeholder, a query or a fragment")
	}
	if a.CheckPath != "" {
		checkPath(add, "archive.check_path", a.CheckPath)
	}
}

func checkArchiveCall(add func(string, ...any), field string, c ArchiveCall, form bool, inPath ...string) {
	if c.Method != http.MethodPost && c.Method != http.MethodPut {
		add("%s.method must be POST or PUT", field)
	}
	path := c.Path
	for _, p := range inPath {
		path = strings.ReplaceAll(path, p, "x")
	}
	checkPath(add, field+".path", path)
	if !form {
		if len(c.Metadata) > 0 {
			add("%s.metadata is only for the format form", field)
		}
		return
	}
	names := []string{"name"}
	for _, p := range inPath {
		names = append(names, strings.Trim(p, "{}"))
	}
	if _, err := checkTemplate(c.Metadata, names); err != nil {
		add("%s.metadata %w", field, err)
	}
}

// validArchiveLink accepts an https URL whose host is fixed: {id} may stand
// only in the path. withID says whether it must be there.
func validArchiveLink(link string, withID bool) bool {
	rest, ok := strings.CutPrefix(link, "https://")
	host, path, _ := strings.Cut(rest, "/")
	if !ok || len(link)+128 > notify.MaxArchiveLink || checkBaseURL(strings.ReplaceAll(link, "{id}", "x")) != nil || strings.Contains(host, "{") {
		return false
	}
	u, err := url.Parse(strings.ReplaceAll(link, "{id}", "x"))
	return err == nil && !strings.ContainsAny(u.Path, "{}") && strings.Contains(path, "{id}") == withID
}

// Place is a digest of the settings that say where the files are. a must be
// resolved. The label and the pointers do not count.
func (a Archive) Place() string {
	b, _ := json.Marshal(struct {
		Type, Connector, FolderID, Format, Link string
		Create, Update                          *ArchiveCall
	}{a.Type, a.Connector, a.FolderID, a.Format, a.Link, a.Create, a.Update})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// ReportsWeekly reports whether the archive holds a weekly report.
func (a Archive) ReportsWeekly() bool { return a.WeeklyReport == nil || *a.WeeklyReport }

// String returns the settings as JSON.
func (a Archive) String() string { return asJSON(a) }

// GoString makes %#v print the same JSON as String.
func (a Archive) GoString() string { return a.String() }
