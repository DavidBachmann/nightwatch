package observe

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"io"
)

var byteOrderMark = []byte("\xef\xbb\xbf")

// RecordScanner splits a log export into records. It reads two framings and
// chooses one from the first line that is not blank:
//
//   - JSON lines, one object per line, when that line holds more than "{";
//   - a stream of indented objects, as fly logs --json writes, when that
//     line is exactly "{". Each object opens with "{" at the start of a
//     line and ends on the line where its braces balance outside strings.
//
// A record longer than the limit, an object that never closes, and text
// between objects come back as a broken record: Bytes is empty and Reason
// holds the code. In a stream, scanning then goes on at the next line that
// starts with "{", so one broken object never swallows the rest. Such a
// line always opens an object: a JSON string cannot hold a line break, and
// an indenting encoder indents every nested object.
type RecordScanner struct {
	br      *bufio.Reader
	max     int
	decided bool
	stream  bool
	// first is true until the first JSON line, which may start with a
	// byte order mark.
	first bool

	data   []byte
	reason string
	// err is the read error that ends the input. It is io.EOF at the end.
	err error

	// buf holds the object that a stream is reading.
	buf []byte
	// held is a line that opens the next object. It points into br, and
	// stays valid because nothing reads between two calls to Scan.
	held    []byte
	heldEnd bool
	holding bool
	// midLine says that the last piece of a line did not end it.
	midLine bool
}

// NewRecordScanner reads records of at most maxBytes from src. A zero or
// negative maxBytes takes DefaultMaxLineBytes.
func NewRecordScanner(src io.Reader, maxBytes int) *RecordScanner {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxLineBytes
	}
	// Two extra bytes leave room for "\r\n" after a line of the maximum size.
	return &RecordScanner{br: bufio.NewReaderSize(src, maxBytes+2), max: maxBytes, first: true}
}

// Scan advances to the next record. It returns false at the end of the
// input or on a read error.
func (s *RecordScanner) Scan() bool {
	if !s.decided {
		s.decide()
	}
	if s.stream {
		return s.scanObject()
	}
	return s.scanLine()
}

// Bytes returns the record without surrounding white space. A blank JSON
// line is empty, and so is a broken record. The next Scan may overwrite it.
func (s *RecordScanner) Bytes() []byte { return s.data }

// Reason returns ReasonLineTooLong or ReasonInvalidJSON for a broken record,
// and "" for any other.
func (s *RecordScanner) Reason() string { return s.reason }

// Err returns the read error that stopped Scan, or nil at the end of the
// input.
func (s *RecordScanner) Err() error {
	if errors.Is(s.err, io.EOF) {
		return nil
	}
	return s.err
}

// decide chooses the framing from the first line that is not blank. It
// only peeks, so the records still hold every byte.
func (s *RecordScanner) decide() {
	s.decided = true
	peek, err := s.br.Peek(s.br.Size())
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		s.err = err
		return
	}
	rest := bytes.TrimPrefix(peek, byteOrderMark)
	for len(rest) > 0 {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte("\n"))
		if blank(line) {
			continue
		}
		s.stream = string(bytes.TrimRight(line, " \t\r")) == "{"
		break
	}
	if s.stream && bytes.HasPrefix(peek, byteOrderMark) {
		s.br.Discard(len(byteOrderMark))
	}
}

func blank(b []byte) bool {
	return len(bytes.Trim(b, " \t\r\n")) == 0
}

// scanLine reads one JSON line. A line longer than the limit is skipped to
// its end.
func (s *RecordScanner) scanLine() bool {
	if s.err != nil {
		return false
	}
	line, err := s.br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = s.br.ReadSlice('\n')
		}
		s.err, s.first = err, false
		s.data, s.reason = nil, ReasonLineTooLong
		return true
	}
	s.err = err
	if len(line) == 0 {
		return false
	}
	if s.first {
		line, s.first = bytes.TrimPrefix(line, byteOrderMark), false
	}
	s.data, s.reason = bytes.TrimSpace(line), ""
	return true
}

// scanObject reads one object of a stream, with any broken text after it,
// up to the next line that starts with "{".
func (s *RecordScanner) scanObject() bool {
	s.buf = s.buf[:0]
	open, reason := false, ""
	depth, inString, escaped := 0, false, false
	for {
		chunk, start, end, ok := s.chunk()
		if !ok {
			if !open {
				return false
			}
			// The input ended inside the object.
			s.data, s.reason = nil, cmp.Or(reason, ReasonInvalidJSON)
			return true
		}
		if open && start && chunk[0] == '{' {
			s.held, s.heldEnd, s.holding = chunk, end, true
			s.data, s.reason = nil, cmp.Or(reason, ReasonInvalidJSON)
			return true
		}
		if !open {
			if blank(chunk) {
				continue
			}
			open = true
			if !start || chunk[0] != '{' {
				reason = ReasonInvalidJSON
			}
		}
		if reason != "" {
			continue
		}
		if len(s.buf)+len(chunk) > s.max+2 {
			reason = ReasonLineTooLong
			continue
		}
		s.buf = append(s.buf, chunk...)
		for _, c := range chunk {
			if inString {
				switch {
				case escaped:
					escaped = false
				case c == '\\':
					escaped = true
				case c == '"':
					inString = false
				}
				continue
			}
			switch c {
			case '"':
				inString = true
			case '{':
				depth++
			case '}':
				depth--
			}
		}
		switch {
		case !end:
		case inString:
			reason = ReasonInvalidJSON
		case depth <= 0:
			s.data, s.reason = bytes.TrimSpace(s.buf), ""
			return true
		}
	}
}

// chunk returns the next piece of a line, and whether the piece starts and
// ends the line. A line longer than the buffer comes in several pieces. It
// returns false after the last piece.
func (s *RecordScanner) chunk() (data []byte, start, end, ok bool) {
	if s.holding {
		s.holding = false
		return s.held, true, s.heldEnd, true
	}
	if s.err != nil {
		return nil, false, false, false
	}
	data, err := s.br.ReadSlice('\n')
	full := errors.Is(err, bufio.ErrBufferFull)
	if err != nil && !full {
		s.err = err
	}
	start, s.midLine = !s.midLine, full
	return data, start, !full, len(data) > 0
}
