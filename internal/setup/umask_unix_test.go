//go:build unix

package setup

import (
	"context"
	"os"
	"syscall"
	"testing"
)

// A strict umask must not leave the rendered configs unreadable for the
// image's non-root user.
func TestConfigsStayWorldReadableUnderStrictUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	h := newHarness(t)
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	paths := []string{wakeKeyPath(h.repo), connectionIDPath(h.repo), statePath(h.repo)}
	for _, c := range configRoles {
		paths = append(paths, configPath(h.repo, c.role))
	}
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s: mode %v, %v; want 0644", p, fi.Mode().Perm(), err)
		}
	}
}
