package setup

import (
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

// State is what setup remembers between runs, in
// deploy/generated/setup-state.json. It holds no secret.
type State struct {
	Org                string `json:"org,omitempty"`
	Prefix             string `json:"prefix,omitempty"`
	Email              string `json:"email,omitempty"`
	From               string `json:"from,omitempty"`
	Demo               *bool  `json:"demo,omitempty"`
	JobReceipts        *bool  `json:"job_receipts,omitempty"`
	InvestigatorSprite string `json:"investigator_sprite,omitempty"`
	NotifierSprite     string `json:"notifier_sprite,omitempty"`
	ExpertModel        string `json:"expert_model,omitempty"`
	GuardModel         string `json:"guard_model,omitempty"`
	Containment        *bool  `json:"containment,omitempty"`
	ResponderSprite    string `json:"responder_sprite,omitempty"`
	// TokenSprites are the Sprites that the detector's Sprites token covers,
	// as setup minted it. A token from before this field may cover only
	// the investigator and the notifier.
	TokenSprites []string `json:"token_sprites,omitempty"`

	// SecretsPending is set while setup stages a new secret set. A run
	// that dies halfway leaves apps with values that do not match, so the
	// next run replaces every secret again.
	SecretsPending bool `json:"secrets_pending,omitempty"`
	// Deployed and Installed map each app and Sprite to the fingerprint of
	// what runs there.
	Deployed  map[string]string `json:"deployed,omitempty"`
	Installed map[string]string `json:"installed,omitempty"`
	// Egress maps each Sprite to the egress rule sets that setup sent there
	// or that the API showed after such a write, newest last, so that a
	// later run can tell its own policy from someone else's.
	Egress map[string][][]doctor.EgressRule `json:"egress,omitempty"`
	// DetectorBehind is set from the evidence deploy to the detector deploy
	// while setup moves the evidence host. The running detector then names
	// the old host, which does not start the evidence Machine.
	DetectorBehind bool `json:"detector_behind,omitempty"`
	// Feeds maps each app that nightwatch connect paired to how far it came.
	Feeds map[string]FeedState `json:"feeds,omitempty"`
	// DoctorPassed and TestEmailReceipt are cleared whenever setup changes
	// something.
	DoctorPassed     bool   `json:"doctor_passed,omitempty"`
	TestEmailReceipt string `json:"test_email_receipt,omitempty"`
}

func generatedDir(repo string) string { return filepath.Join(repo, "deploy", "generated") }

func statePath(repo string) string {
	return filepath.Join(generatedDir(repo), "setup-state.json")
}

func loadState(repo string) (*State, error) {
	b, err := readOptional(statePath(repo))
	if err != nil {
		return nil, err
	}
	s := &State{}
	if b != nil {
		if err := json.Unmarshal(b, s); err != nil {
			return nil, fmt.Errorf("read %s: %w; delete it to start again", statePath(repo), err)
		}
	}
	if s.Deployed == nil {
		s.Deployed = map[string]string{}
	}
	if s.Installed == nil {
		s.Installed = map[string]string{}
	}
	return s, nil
}

func (s *State) save(repo string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writePublic(statePath(repo), append(b, '\n'))
}
