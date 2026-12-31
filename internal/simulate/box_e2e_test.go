package simulate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
)

const (
	boxFolderLink = "https://app.box.com/folder/" + boxFolderID
	boxFileLink   = "https://app.box.com/file/1001"
)

// fakeBox plays Box for one folder. The first file gets the ID 1001.
type fakeBox struct {
	mu sync.Mutex
	// names holds the name of each file, and versions how often it was
	// stored.
	names    map[string]string
	versions map[string]int
	calls    int
	// status, when set, answers every call. hang holds every call until the
	// caller gives up.
	status int
	hang   bool
}

func newFakeBox() *fakeBox { return &fakeBox{names: map[string]string{}, versions: map[string]int{}} }

func (b *fakeBox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	b.calls++
	status, hang := b.status, b.hang
	b.mu.Unlock()
	switch {
	case hang:
		// The server sees a lost caller only after it has read the body.
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
		return
	case status != 0:
		w.WriteHeader(status)
		return
	}
	form, err := r.MultipartReader()
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var attributes struct {
		Name   string `json:"name"`
		Parent struct {
			ID string `json:"id"`
		} `json:"parent"`
	}
	for _, part := range []string{"attributes", "file"} {
		p, err := form.NextPart()
		if err != nil || p.FormName() != part || part == "attributes" && json.NewDecoder(p).Decode(&attributes) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/upload/files/"), "/content")
	if id == "content" {
		if attributes.Parent.ID != boxFolderID {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		for id, name := range b.names {
			if name == attributes.Name {
				w.WriteHeader(http.StatusConflict)
				fmt.Fprintf(w, `{"type": "error", "status": 409, "code": "item_name_in_use", "context_info": {"conflicts": %s}}`, b.file(id))
				return
			}
		}
		id = fmt.Sprint(1001 + len(b.names))
	} else if b.names[id] == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	b.names[id] = attributes.Name
	b.versions[id]++
	// Box answers 201 to a new version too.
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintf(w, `{"total_count": 1, "entries": [%s]}`, b.file(id))
}

// file is a file as Box shows it. Its version has an ID of its own.
func (b *fakeBox) file(id string) string {
	return fmt.Sprintf(`{"type": "file", "id": %q, "file_version": {"type": "file_version", "id": "9%s%d"}}`, id, id, b.versions[id])
}

func (b *fakeBox) stored(id string) (name string, versions, files int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.names[id], b.versions[id], len(b.names)
}

func (b *fakeBox) called() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls
}

func archiveState(v detector.CaseView) string {
	if v.Archive == nil {
		return "none"
	}
	return v.Archive.State
}

// The case's file is in Box soon after the case opens. The same file gets a
// version with the answer and one with the resolution, and the second page
// links to it.
func TestLiveArchiveInBox(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the pause between two uploads")
	}
	t.Parallel()
	box := newFakeBox()
	gate := &gatedModel{Provider: scripted{}, reached: make(chan struct{}), open: make(chan struct{})}
	l := startLive(t, func(o *stackOptions) { o.box, o.provider = box, gate })
	l.enable(detector.AddWatchRequest{CredentialRef: liveCaller})
	l.send(liveCaller, http.StatusOK, l.match)
	l.eventually("the file is in Box", func() bool { _, n, _ := box.stored("1001"); return n > 0 })
	// The detector knows the file once the case page shows it.
	l.eventually("the case links to the file", func() bool { a := l.caseView().Archive; return a != nil && a.URL == boxFileLink })
	name, _, _ := box.stored("1001")
	if !strings.HasPrefix(name, "NW-42 ") || !strings.HasSuffix(name, " Guest list.pdf") {
		t.Errorf("file name = %q", name)
	}
	close(gate.open)
	l.finished("accepted")
	pages := l.phone.sent(http.StatusOK)
	if len(pages) != 3 {
		t.Fatalf("messages = %+v, want the test page and two pages", pages)
	}
	if first := pages[1].Text; !strings.HasSuffix(first, "\nCase: "+boxFolderLink) && !strings.HasSuffix(first, "\nCase: "+boxFileLink) {
		t.Errorf("first page = %q, want a Box link", first)
	}
	if !strings.HasSuffix(pages[2].Text, "\nCase: "+boxFileLink) {
		t.Errorf("second page = %q, want the link to the file", pages[2].Text)
	}

	settled := func(more int) {
		t.Helper()
		l.eventually("the copy is up to date", func() bool {
			_, n, _ := box.stored("1001")
			return n >= more && archiveState(l.caseView()) == detector.ArchiveCurrent
		})
	}
	settled(2)
	_, before, _ := box.stored("1001")
	// The watch has no approval for case files, and the archive needs none.
	if _, err := l.operator.Resolve(context.Background(), "NW-42", closeActor, closeReason); err != nil {
		t.Fatal(err)
	}
	settled(before + 1)
	if _, n, files := box.stored("1001"); files != 1 || n > before+3 {
		t.Errorf("Box holds %d files and %d versions of the first, want one file", files, n)
	}
	// The case is at rest, so nothing calls Box any more.
	calls := box.called()
	time.Sleep(2 * time.Second)
	if n := box.called(); n != calls {
		t.Errorf("%d calls for a case at rest", n-calls)
	}
}

// Every page goes out on time while Box is down or does not answer.
func TestLivePagesDoNotWaitForBox(t *testing.T) {
	for name, box := range map[string]*fakeBox{"503": {status: http.StatusServiceUnavailable}, "hang": {hang: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := startLive(t, func(o *stackOptions) { o.box = box })
			l.enable(detector.AddWatchRequest{CredentialRef: liveCaller})
			sent := time.Now()
			l.send(liveCaller, http.StatusOK, l.match)
			l.finished("accepted")
			// One call to a Box that hangs takes 10 seconds.
			if took := time.Since(sent); took > 8*time.Second {
				t.Errorf("the pages took %s", took)
			}
			for _, m := range l.phone.sent(http.StatusOK)[1:] {
				if !strings.HasSuffix(m.Text, "\nCase: "+boxFolderLink) {
					t.Errorf("page = %q, want the link to the folder", m.Text)
				}
			}
			l.eventually("the upload was tried", func() bool { return box.called() > 0 })
			if s := archiveState(l.caseView()); s == detector.ArchiveCurrent || s == "none" {
				t.Errorf("archive state = %s", s)
			}
		})
	}
}

// The first weekly report goes to Box at once, through the real notifier.
func TestLiveWeeklyReportInBox(t *testing.T) {
	t.Parallel()
	box := newFakeBox()
	l := startLive(t, func(o *stackOptions) { o.box, o.weekly = box, true })
	l.eventually("the report is in Box", func() bool { _, n, _ := box.stored("1001"); return n > 0 })
	name, _, _ := box.stored("1001")
	if !strings.HasPrefix(name, "Nightwatch weekly report ") {
		t.Errorf("file name = %q", name)
	}
	calls := box.called()
	time.Sleep(2 * time.Second)
	if n := box.called(); n != calls || len(l.phone.sent(0)) != 0 {
		t.Errorf("%d more calls to Box and the messages %v, want neither", n-calls, l.phone.sent(0))
	}
}
