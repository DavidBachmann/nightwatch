package simulate

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
)

// maxEmailBody matches the largest email the notifier sends: a case file of
// at most 1 MiB, base64 encoded, plus the text.
const maxEmailBody = 2 << 20

// email is one message that the stand-in gateway accepted.
type email struct {
	ID          string
	At          time.Time
	From        string
	To          []string
	Subject     string
	Text        string
	Attachments []attachment
}

type attachment struct {
	Filename string
	Content  []byte
}

// gateway stands in for the connector gateway in front of Resend. It accepts
// POST /emails as Resend does, keeps every email for the run's story, and
// answers like Resend: an email ID, the same ID again for a repeated
// Idempotency-Key with the same body, and 409 for that key with another
// body. It sends nothing anywhere. channel, when set, answers every other
// path as the service of a notifier channel. box, when set, answers the paths
// of Box.
type gateway struct {
	channel http.Handler
	box     http.Handler

	mu   sync.Mutex
	sent []email
	// keys maps an Idempotency-Key to the body digest and the email ID.
	keys map[string]idempotentSend
}

type idempotentSend struct {
	digest [sha256.Size]byte
	id     string
}

func newGateway() *gateway {
	return &gateway{keys: map[string]idempotentSend{}}
}

// emailJSON is the part of a Resend email request that the story shows.
type emailJSON struct {
	From        string   `json:"from"`
	To          []string `json:"to"`
	Subject     string   `json:"subject"`
	Text        string   `json:"text"`
	HTML        string   `json:"html"`
	Attachments []struct {
		Filename string `json:"filename"`
		Content  string `json:"content"`
	} `json:"attachments"`
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if g.box != nil && (strings.HasPrefix(r.URL.Path, "/upload/") || strings.HasPrefix(r.URL.Path, "/2.0/")) {
		g.box.ServeHTTP(w, r)
		return
	}
	if g.channel != nil && r.URL.Path != "/emails" {
		g.channel.ServeHTTP(w, r)
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/emails" {
		resendError(w, http.StatusNotFound, "not_found", "The requested endpoint does not exist.")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxEmailBody))
	if err != nil {
		resendError(w, http.StatusRequestEntityTooLarge, "validation_error", "The email is too large.")
		return
	}
	var req emailJSON
	if err := json.Unmarshal(body, &req); err != nil {
		resendError(w, http.StatusUnprocessableEntity, "validation_error", "The body is not a JSON email.")
		return
	}
	m := email{At: time.Now(), From: req.From, To: req.To, Subject: req.Subject, Text: req.Text}
	if m.Text == "" {
		m.Text = req.HTML
	}
	for _, a := range req.Attachments {
		content, err := base64.StdEncoding.DecodeString(a.Content)
		if err != nil || a.Filename == "" {
			resendError(w, http.StatusUnprocessableEntity, "validation_error", "Each attachment needs a filename and base64 content.")
			return
		}
		m.Attachments = append(m.Attachments, attachment{Filename: a.Filename, Content: content})
	}
	if m.From == "" || len(m.To) == 0 || m.Subject == "" || m.Text == "" {
		resendError(w, http.StatusUnprocessableEntity, "validation_error", "An email needs from, to, subject and text.")
		return
	}

	key := r.Header.Get("Idempotency-Key")
	digest := sha256.Sum256(body)
	g.mu.Lock()
	defer g.mu.Unlock()
	if prev, ok := g.keys[key]; ok && key != "" {
		if prev.digest != digest {
			resendError(w, http.StatusConflict, "invalid_idempotent_request", "This idempotency key was used with another payload.")
			return
		}
		writeEmailID(w, prev.id)
		return
	}
	m.ID = newEmailID()
	g.sent = append(g.sent, m)
	if key != "" {
		g.keys[key] = idempotentSend{digest: digest, id: m.ID}
	}
	writeEmailID(w, m.ID)
}

// emails returns a copy of the accepted emails, oldest first.
func (g *gateway) emails() []email {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]email(nil), g.sent...)
}

func writeEmailID(w http.ResponseWriter, id string) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"id": id})
}

func resendError(w http.ResponseWriter, status int, name, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"statusCode": status, "name": name, "message": message})
}

// newEmailID returns a random version 4 UUID, the form of a Resend email ID.
func newEmailID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// render writes the email as a mail client would show it, each line
// indented by prefix.
func (m email) render(w io.Writer, prefix string) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "From:    %s\n", m.From)
	fmt.Fprintf(&b, "To:      %s\n", strings.Join(m.To, ", "))
	fmt.Fprintf(&b, "Subject: %s\n", m.Subject)
	for _, a := range m.Attachments {
		fmt.Fprintf(&b, "Attached: %s (%s bytes)\n", a.Filename, count(len(a.Content)))
	}
	b.WriteString("\n")
	b.WriteString(strings.TrimRight(m.Text, "\n"))
	for line := range strings.SplitSeq(b.String(), "\n") {
		fmt.Fprintf(w, "%s%s\n", prefix, printable(line))
	}
}

// printable replaces control and format characters, so a message cannot
// move the cursor in a terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, s)
}
