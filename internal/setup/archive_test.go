package setup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

func (h *harness) addBox(folder string, confirm map[string]bool) (string, error) {
	var out bytes.Buffer
	err := AddBox(context.Background(), Options{Repo: h.repo}, folder, h.deps(&fakePrompter{t: h.t, confirm: confirm}), &out)
	return out.String(), err
}

// The command writes the folder. The next setup asks for the connector,
// offers to narrow its access and turns the archive on in the detector.
func TestAddBoxThenSetup(t *testing.T) {
	h := newHarness(t)
	out, err := h.addBox("123456789", nil)
	if err != nil || !strings.Contains(out, "invite each person who gets alerts to the folder as a viewer") || !strings.Contains(out, "3. Run nightwatch setup.") {
		t.Fatalf("%v\n%s", err, out)
	}
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addConn("conn_box", "box", map[string]any{"name_prefix": "nightwatch-notifier"})
	opts := Options{Yes: true, Email: "ops@nightwatch.test"}
	if out, err = h.run(context.Background(), opts, Auto{}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "connector Box for nightwatch-notifier") || !strings.Contains(out, "switched conn_box to the label nightwatch-notifier") {
		t.Errorf("output:\n%s", out)
	}
	cfg, err := notifier.LoadConfig(configPath(h.repo, "notifier"))
	if err != nil || cfg.Archive == nil || cfg.Archive.String() != `{"type":"box","connector":"box","folder_id":"123456789"}` {
		t.Errorf("notifier config = %+v, %v", cfg.Archive, err)
	}
	detectorArchive := func() bool {
		b, err := os.ReadFile(configPath(h.repo, "detector"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(b), `"archive": "Box"`)
	}
	if !detectorArchive() {
		t.Error("the detector config does not turn the archive on")
	}
	weekly := func() string {
		doc, err := readConfig(configPath(h.repo, "detector"))
		if err != nil {
			t.Fatal(err)
		}
		n, _ := doc["notifier"].(map[string]any)
		place, _ := n["weekly_report"].(string)
		return place
	}
	first := weekly()
	if first == "" {
		t.Error("the weekly report is not on by default")
	}
	if out, err = h.run(context.Background(), Options{Yes: true}, Auto{}); err != nil || !strings.Contains(out, "Everything exists. Nothing to change.") {
		t.Errorf("second run: %v\n%s", err, out)
	}

	// A new folder keeps the connector's name.
	writeNotifier(t, h.repo, `{"archive": {"type": "box", "connector": "my-box", "folder_id": "1"}}`)
	if out, err := h.addBox("2", map[string]bool{"Run nightwatch setup now?": false}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	doc, err := readConfig(filepath.Join(h.repo, "deploy", "notifier.json"))
	if box, _ := doc["archive"].(map[string]any); err != nil || box["connector"] != "my-box" || box["folder_id"] != "2" {
		t.Errorf("box = %v, %v", doc["archive"], err)
	}

	// A new folder has another place, and the setting turns the report off.
	writeNotifier(t, h.repo, `{"archive": {"type": "box", "folder_id": "2"}}`)
	if out, err := h.run(context.Background(), Options{Yes: true}, Auto{}); err != nil || weekly() == "" || weekly() == first {
		t.Errorf("another folder: %v, place %q after %q\n%s", err, weekly(), first, out)
	}
	writeNotifier(t, h.repo, `{"archive": {"type": "box", "folder_id": "2", "weekly_report": false}}`)
	if out, err := h.run(context.Background(), Options{Yes: true}, Auto{}); err != nil || weekly() != "" || !detectorArchive() {
		t.Errorf("weekly report off: %v, place %q\n%s", err, weekly(), out)
	}

	// Without the section, setup turns the archive off, and says nothing
	// about it. The connector is gone from the Sprite too.
	writeNotifier(t, h.repo, `{}`)
	h.api.conns = slices.DeleteFunc(h.api.conns, func(c map[string]any) bool { return c["id"] == "conn_box" })
	out, err = h.run(context.Background(), Options{Yes: true}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, " Box") || strings.Contains(out, " archive") {
		t.Errorf("setup without an archive speaks of one:\n%s", out)
	}
	if cfg, err := notifier.LoadConfig(configPath(h.repo, "notifier")); err != nil || cfg.Archive != nil {
		t.Errorf("notifier config = %+v, %v", cfg.Archive, err)
	}
	if detectorArchive() {
		t.Error("the archive stays on without the section")
	}
}

func TestAddBoxRefusesAFolder(t *testing.T) {
	for _, folder := range []string{"", "0", "12a", "https://app.box.com/folder/5"} {
		h := newHarness(t)
		if _, err := h.addBox(folder, nil); err == nil {
			t.Errorf("folder %q was accepted", folder)
		}
		if _, err := os.Stat(filepath.Join(h.repo, "deploy", "notifier.json")); err == nil {
			t.Errorf("folder %q was written", folder)
		}
	}
}

// The command leaves the description of another storage alone, and setup
// asks for its connector by name.
func TestSetupWithAnotherArchive(t *testing.T) {
	h := newHarness(t)
	writeNotifier(t, h.repo, `{"archive": {"type": "http", "connector": "documents", "label": "Documents", "format": "raw",
		"create": {"path": "/cases/{file}"}, "link": "https://documents.test/cases/{file}"}}`)
	if _, err := h.addBox("5", nil); err == nil || !strings.Contains(err.Error(), "another archive") {
		t.Errorf("err = %v", err)
	}
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addCustom("conn_docs", "documents", labels(LabelNotifier))
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err != nil || !strings.Contains(out, "exists  connector documents for nightwatch-notifier") {
		t.Fatalf("%v\n%s", err, out)
	}
	b, err := os.ReadFile(configPath(h.repo, "detector"))
	if err != nil || !strings.Contains(string(b), `"archive": "Documents"`) {
		t.Errorf("detector config, %v:\n%s", err, b)
	}
}
