//go:build unix

package offline

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO in place of a file fails the read at once. An open of a FIFO
// without a writer would wait forever, so the test sets a deadline. After
// the deadline it opens the FIFO for writing, which ends a read that hangs.
func TestReadRefusesAFIFOWithoutWaiting(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "frame.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("this system cannot make a FIFO: %v", err)
	}
	d, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for name, read := range map[string]func() error{
		"Dir.Read": func() error { _, err := d.Read("frame.json", 100); return err },
		"ReadPath": func() error { _, err := ReadPath(fifo, 100); return err },
	} {
		done := make(chan error, 1)
		go func() { done <- read() }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "is not a regular file") {
				t.Errorf("%s of a FIFO = %v, want a refusal", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s of a FIFO still waits after 5s", name)
			if w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				w.Close()
			}
			<-done
		}
	}

	// A FIFO can replace the file after the type check. The open
	// flags alone then keep the open from waiting.
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	done := make(chan error, 1)
	go func() {
		f, err := root.OpenFile("frame.json", os.O_RDONLY|openFlags, 0)
		if err == nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("open of a FIFO with the open flags = %v, want an open file for the type check", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("an open of a FIFO with the open flags still waits after 5s")
		if w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		<-done
	}
}
