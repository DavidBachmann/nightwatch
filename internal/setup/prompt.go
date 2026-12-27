package setup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// Prompter asks the operator questions.
type Prompter interface {
	// Interactive is false for the version that runs with -yes.
	Interactive() bool
	// Ask returns the answer, or def for an empty answer.
	Ask(ctx context.Context, question, def string) (string, error)
	Confirm(ctx context.Context, question string, def bool) (bool, error)
	// Secret reads an answer without echoing it.
	Secret(ctx context.Context, question string) (string, error)
}

// Auto answers for a run with -yes: each question gets its default, and
// each confirmation gets a yes. Setup decides which confirmations it asks
// at all; it never asks Auto about the test email unless -test-email is
// set.
type Auto struct{}

func (Auto) Interactive() bool { return false }

func (Auto) Ask(_ context.Context, question, def string) (string, error) {
	if def == "" {
		return "", fmt.Errorf("no answer for %q in a run with -yes", question)
	}
	return def, nil
}

func (Auto) Confirm(context.Context, string, bool) (bool, error) { return true, nil }

func (Auto) Secret(_ context.Context, question string) (string, error) {
	return "", fmt.Errorf("cannot ask for %q in a run with -yes", question)
}

// Terminal asks on a terminal, or on any input stream.
type Terminal struct {
	In  *os.File
	Out io.Writer

	once  sync.Once
	lines chan lineResult
}

type lineResult struct {
	line string
	err  error
}

func (t *Terminal) Interactive() bool { return true }

// readLine reads in the background, so Ctrl-C ends a question at once.
func (t *Terminal) readLine(ctx context.Context) (string, error) {
	t.once.Do(func() {
		t.lines = make(chan lineResult)
		go func() {
			r := bufio.NewReader(t.In)
			for {
				line, err := r.ReadString('\n')
				t.lines <- lineResult{line, err}
				if err != nil {
					return
				}
			}
		}()
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case l := <-t.lines:
		if l.err != nil && l.line == "" {
			if errors.Is(l.err, io.EOF) {
				return "", errors.New("the input ended before the answer; run with -yes and flags to set up without questions")
			}
			return "", l.err
		}
		return strings.TrimSpace(l.line), nil
	}
}

func (t *Terminal) Ask(ctx context.Context, question, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(t.Out, "%s [%s]: ", question, def)
	} else {
		fmt.Fprintf(t.Out, "%s: ", question)
	}
	answer, err := t.readLine(ctx)
	if err != nil {
		fmt.Fprintln(t.Out)
		return "", err
	}
	if answer == "" {
		return def, nil
	}
	return answer, nil
}

func (t *Terminal) Confirm(ctx context.Context, question string, def bool) (bool, error) {
	hint := "y/N"
	if def {
		hint = "Y/n"
	}
	for {
		fmt.Fprintf(t.Out, "%s [%s]: ", question, hint)
		answer, err := t.readLine(ctx)
		if err != nil {
			fmt.Fprintln(t.Out)
			return false, err
		}
		switch strings.ToLower(answer) {
		case "":
			return def, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		fmt.Fprintln(t.Out, "Type y or n.")
	}
}

// Secret turns off the terminal's echo with stty, because the standard
// library has no other way to do it.
func (t *Terminal) Secret(ctx context.Context, question string) (string, error) {
	fmt.Fprintf(t.Out, "%s (the input stays hidden): ", question)
	if isTerminal(t.In) {
		if err := t.stty("-echo"); err == nil {
			defer t.stty("echo")
		}
	}
	answer, err := t.readLine(ctx)
	fmt.Fprintln(t.Out)
	return answer, err
}

func (t *Terminal) stty(arg string) error {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = t.In
	return cmd.Run()
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
