package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

const archiveBox = "box"

func isBox(a *notifier.Archive) bool { return a != nil && a.Type == archiveBox }

func parseArchive(section any) (*notifier.Archive, error) {
	raw, err := json.Marshal(section)
	if err != nil {
		return nil, err
	}
	a, err := notifier.ParseArchive(raw)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// AddBox turns on the archive: it writes the Box folder to
// deploy/notifier.json and offers to run setup, which waits for the Box
// connector. It handles no secret. Box is connected in the Sprites
// dashboard.
func AddBox(ctx context.Context, opts Options, folder string, deps Deps, out io.Writer) error {
	if err := checkRepo(opts.Repo); err != nil {
		return err
	}
	if !notifier.ValidBoxFolder(folder) {
		return errors.New("-folder must be the number at the end of the folder's address in Box, such as 123456789 in https://app.box.com/folder/123456789; " +
			"0 is the whole account and is not allowed")
	}
	doc, path, err := baseConfig(opts.Repo, "notifier", exampleOf("notifier"))
	if err != nil {
		return err
	}
	box, ok := doc["archive"].(map[string]any)
	if ok && box["type"] != archiveBox || !ok && doc["archive"] != nil {
		return fmt.Errorf("%s describes another archive; remove its archive section first", path)
	}
	if !ok {
		box = map[string]any{"type": archiveBox, "connector": archiveBox}
	}
	old, _ := box["folder_id"].(string)
	box["folder_id"] = folder
	doc["archive"] = box
	if _, err := parseArchive(box); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := saveNotifier(opts.Repo, doc); err != nil {
		return err
	}
	state, err := loadState(opts.Repo)
	if err != nil {
		return err
	}
	r := &run{opts: opts, deps: deps, out: out, p: deps.Prompter, state: state}
	r.say("The Box folder %s is in deploy/notifier.json. Nightwatch keeps one PDF for each case there.", folder)
	if old != "" && old != folder {
		r.say("The PDFs in the old folder %s stay there. A case moves to the new folder at its next change.", old)
	}
	r.say("The PDFs hold real names from your cases. Everyone who can open the folder can read them.")
	r.say("\n1. In Box, invite each person who gets alerts to the folder as a viewer. The links in the alerts grant no access,")
	r.say("   and Nightwatch never changes who can open the folder.")
	r.say("2. Connect Box in the Sprites dashboard. Setup shows the link and waits for it. The connector can reach the whole")
	r.say("   Box account that you sign in with. If you can, use an account that sees only this folder.")
	if state.Prefix == "" {
		r.say("3. Run nightwatch setup.")
		return nil
	}
	ok, err = r.p.Confirm(ctx, "3. Run nightwatch setup now? It suggests your last answers and deploys this checkout.", true)
	if err != nil {
		return err
	}
	if !ok {
		r.say("Next: run nightwatch setup. It turns the archive on.")
		return nil
	}
	return Run(ctx, opts, deps, out)
}
