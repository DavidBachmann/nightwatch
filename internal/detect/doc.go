// Package detect holds the one-minute window model, the fixed baselines and
// Watchman's fixed rules. Each rule names the MITRE ATT&CK techniques that
// it watches for.
//
// Its functions are pure: they take a window and a baseline and return a
// signal. The package must never read the clock, touch storage or send
// anything over the network.
package detect
