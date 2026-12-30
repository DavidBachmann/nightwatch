// Package detect holds the one-minute window model, the fixed baselines and
// the detector's fixed rules. Each fixed rule names the MITRE ATT&CK techniques
// that it watches for. It also holds the exact-operation watch, a rule that
// an operator adds and that matches single observations.
//
// Its functions are pure: they take a window and a baseline, or a watch and
// an observation, and return a decision. The package must never read the
// clock, touch storage or send anything over the network.
package detect
