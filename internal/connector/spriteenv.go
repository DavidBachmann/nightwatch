package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// DefaultLookupTimeout bounds one `sprite-env connectors find` run.
const DefaultLookupTimeout = 10 * time.Second

const (
	maxLookupOutput = 1 << 20
	maxLookupStderr = 4 << 10
)

// CommandRunner runs a command and returns its standard output. It must stop
// the command when ctx is done.
type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// SpriteEnv finds connectors with the `sprite-env` command that every Sprite
// has. The zero value is ready to use.
type SpriteEnv struct {
	// Command is the program to run. Empty means "sprite-env".
	Command string
	// Timeout bounds one lookup. Zero means DefaultLookupTimeout.
	Timeout time.Duration
	// Run runs the command. Nil runs a local program with os/exec.
	Run CommandRunner
}

// Find runs `sprite-env connectors find <query>` and parses its JSON output.
// It rejects a query that starts with "-", which the command would read as a
// flag.
func (s SpriteEnv) Find(ctx context.Context, query string) (Lookup, error) {
	if strings.HasPrefix(query, "-") {
		return Lookup{}, fmt.Errorf("connector query %q must not start with \"-\"", query)
	}
	command := s.Command
	if command == "" {
		command = "sprite-env"
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = DefaultLookupTimeout
	}
	run := s.Run
	if run == nil {
		run = execRunner
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := run(ctx, command, "connectors", "find", query)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
			err = fmt.Errorf("%w (%w)", ctxErr, err)
		}
		return Lookup{}, fmt.Errorf("run %s connectors find: %w", command, err)
	}
	var l Lookup
	if err := json.Unmarshal(out, &l); err != nil {
		return Lookup{}, fmt.Errorf("parse %s connectors find output: %w", command, err)
	}
	if l.Match == "" {
		return Lookup{}, fmt.Errorf("parse %s connectors find output: no match field", command)
	}
	return l, nil
}

// execRunner runs a local program. It caps the output it keeps and puts the
// start of standard error into the error when the program fails.
func execRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	stdout := &capWriter{max: maxLookupOutput}
	stderr := &capWriter{max: maxLookupStderr}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	// A child that keeps the pipes open after the kill must not hold Wait.
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if msg := strings.TrimSpace(stderr.buf.String()); msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	if stdout.overflow {
		return nil, fmt.Errorf("output is larger than %d bytes", maxLookupOutput)
	}
	return stdout.buf.Bytes(), nil
}

// capWriter keeps the first max bytes and drops the rest, so a noisy child
// cannot fill memory or block on a full pipe.
type capWriter struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	n := len(p)
	if room := w.max - w.buf.Len(); n > room {
		w.overflow = true
		p = p[:max(room, 0)]
	}
	w.buf.Write(p)
	return n, nil
}
