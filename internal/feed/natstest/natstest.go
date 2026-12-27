// Package natstest provides an in-process core NATS server for tests: enough
// of the protocol to accept a client, check its user and password, hold its
// subscriptions and deliver messages. It listens on loopback only.
package natstest

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
)

// Server is a fake core NATS server.
type Server struct {
	ln   net.Listener
	user string

	mu    sync.Mutex
	pass  string
	conns map[*conn]bool
	// info replaces the INFO line, and afterSub is sent after a SUB.
	info     string
	afterSub string
	// silent makes the server stop answering, as a dead peer would.
	silent   bool
	accepted int
	wg       sync.WaitGroup
}

type conn struct {
	c       net.Conn
	mu      sync.Mutex
	subject string
	sid     string
}

func (c *conn) send(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.c.Write([]byte(s))
}

// NewServer starts a server that accepts user and pass. The test's cleanup
// closes it.
func NewServer(t testing.TB, user, pass string) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ln: ln, user: user, pass: pass, conns: map[*conn]bool{}}
	s.wg.Add(1)
	go s.accept()
	t.Cleanup(s.Close)
	return s
}

// URL returns the server's nats:// URL.
func (s *Server) URL() string { return "nats://" + s.ln.Addr().String() }

// SetPassword changes the password that later connections need.
func (s *Server) SetPassword(pass string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pass = pass
}

// SetSilent makes the server stop answering PINGs, or answer again.
func (s *Server) SetSilent(silent bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.silent = silent
}

// SetInfo replaces the INFO line that new connections receive.
func (s *Server) SetInfo(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.info = line
}

// SetAfterSub sends line after every SUB, such as a -ERR.
func (s *Server) SetAfterSub(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.afterSub = line
}

func (s *Server) accept() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		fc := &conn{c: c}
		s.mu.Lock()
		s.conns[fc] = true
		s.mu.Unlock()
		s.wg.Add(1)
		go s.serve(fc)
	}
}

func (s *Server) serve(fc *conn) {
	defer s.wg.Done()
	defer func() {
		fc.c.Close()
		s.mu.Lock()
		delete(s.conns, fc)
		s.mu.Unlock()
	}()
	s.mu.Lock()
	info := s.info
	s.mu.Unlock()
	if info == "" {
		info = `INFO {"server_id":"fake","version":"2.10.0","proto":1,"max_payload":1048576,"auth_required":true,"headers":true}`
	}
	fc.send(info + "\r\n")
	r := bufio.NewReader(fc.c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		op, rest, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
		s.mu.Lock()
		silent, afterSub, pass := s.silent, s.afterSub, s.pass
		s.mu.Unlock()
		switch strings.ToUpper(op) {
		case "CONNECT":
			var c struct {
				User string `json:"user"`
				Pass string `json:"pass"`
			}
			if json.Unmarshal([]byte(rest), &c) != nil || c.User != s.user || c.Pass != pass {
				fc.send("-ERR 'Authorization Violation'\r\n")
				return
			}
			s.mu.Lock()
			s.accepted++
			s.mu.Unlock()
		case "SUB":
			f := strings.Fields(rest)
			fc.mu.Lock()
			fc.subject, fc.sid = f[0], f[len(f)-1]
			fc.mu.Unlock()
			if afterSub != "" {
				fc.send(afterSub + "\r\n")
			}
		case "PING":
			if !silent {
				fc.send("PONG\r\n")
			}
		}
	}
}

// Publish sends a message to every connection subscribed to a matching
// subject and returns how many received it.
func (s *Server) Publish(subject string, payload []byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for fc := range s.conns {
		fc.mu.Lock()
		pattern, sid := fc.subject, fc.sid
		fc.mu.Unlock()
		if pattern == "" || !subjectMatches(pattern, subject) {
			continue
		}
		fc.send(fmt.Sprintf("MSG %s %s %d\r\n%s\r\n", subject, sid, len(payload), payload))
		n++
	}
	return n
}

// SendRaw writes protocol text to every connection.
func (s *Server) SendRaw(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for fc := range s.conns {
		fc.send(text)
	}
}

// Drop closes every client connection, as a restarted server would.
func (s *Server) Drop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for fc := range s.conns {
		fc.c.Close()
	}
}

// Authenticated counts the connections that passed authentication.
func (s *Server) Authenticated() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepted
}

// Close stops the server and waits for its goroutines.
func (s *Server) Close() {
	s.ln.Close()
	s.Drop()
	s.wg.Wait()
}

func subjectMatches(pattern, subject string) bool {
	p, sub := strings.Split(pattern, "."), strings.Split(subject, ".")
	for i, tok := range p {
		if tok == ">" {
			return len(sub) > i
		}
		if i >= len(sub) || (tok != "*" && tok != sub[i]) {
			return false
		}
	}
	return len(p) == len(sub)
}
