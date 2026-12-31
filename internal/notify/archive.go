package notify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// CodeConnectAgain means that the storage refused the connector's sign-in,
// so a person must connect it again in the Sprites dashboard.
const CodeConnectAgain = "connect_again"

// MaxArchiveLink bounds the link to a file.
const MaxArchiveLink = 1024

// archiveHandle bounds what the detector stores.
var archiveHandle = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,256}$`)

// ArchiveRef asks for a link to the case's file in the archive, or to the
// folder while Handle is empty.
type ArchiveRef struct {
	Handle string `json:"handle,omitempty"`
}

// ArchiveFile is a PDF for POST /v1/archive.
type ArchiveFile struct {
	// Subject is what the file is about: a case ID, or WeeklySubject of the
	// package cases for the weekly report.
	Subject string
	// Name is the file's name in the archive. It must stay the same for
	// one subject.
	Name string
	// File is the safe form of the name for paths. It must stay the same too.
	File string
	// Handle is the handle of the file that gets a new version, or "" for a
	// first upload.
	Handle  string
	Content []byte
}

type archiveBody struct {
	Subject       string `json:"subject"`
	Name          string `json:"name"`
	File          string `json:"file"`
	Handle        string `json:"handle,omitempty"`
	ContentBase64 string `json:"content_base64"`
}

// ArchivedFile is a file in the archive. Handle is the notifier's name for
// it, which only the notifier can make and read. Link opens the file.
type ArchivedFile struct{ Handle, Link string }

// Archive stores f in the notifier's archive with key as its
// Idempotency-Key. The handle of the result differs from f.Handle when the
// notifier stored a new file.
func (c *Client) Archive(ctx context.Context, key string, f ArchiveFile) (ArchivedFile, error) {
	if len(f.Content) == 0 || len(f.Content) > MaxExportBytes {
		return ArchivedFile{}, fmt.Errorf("an archive file must hold 1 to %d bytes, not %d", MaxExportBytes, len(f.Content))
	}
	body, err := json.Marshal(archiveBody{Subject: f.Subject, Name: f.Name, File: f.File, Handle: f.Handle,
		ContentBase64: base64.StdEncoding.EncodeToString(f.Content)})
	if err != nil {
		return ArchivedFile{}, fmt.Errorf("encode archive file: %w", err)
	}
	r, err := c.send(ctx, c.archiveURL, body, http.Header{"Idempotency-Key": {key}})
	switch {
	case err != nil:
		return ArchivedFile{}, err
	case r.Status != "accepted" || !archiveHandle.MatchString(r.Handle):
		return ArchivedFile{}, errors.New("notifier receipt holds no file handle")
	case len(r.Link) > MaxArchiveLink || !strings.HasPrefix(r.Link, "https://"):
		return ArchivedFile{}, errors.New("notifier receipt holds no https link to the file")
	}
	return ArchivedFile{Handle: r.Handle, Link: r.Link}, nil
}
