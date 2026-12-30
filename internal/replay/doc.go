// Package replay turns a private capture of Watchman's operator pages into
// public frames for a read-only replay. nightwatch demo publish uses it.
//
// The public types hold only approved information: counts, bounded times,
// states and tones from fixed sets, case IDs, evidence IDs, labels from
// fixed sets, and the display names that the publisher passes in. Every
// sentence comes from a fixed template of this package, filled with typed
// values. No public type embeds a Watchman type, a map or raw JSON, so a
// new field of a Watchman view never reaches a public frame on its own.
//
// The converters copy approved fields one by one and check each value.
// They return an error for a value that they cannot prove safe, such as an
// unknown state or an ID of another form. They never copy free text: no
// model text, no evidence data, no operator name, no delivery destination,
// no error text, no Sprite name, no model ID and no name from Watchman's
// config.
//
// This package may import Watchman's exported view types. Watchman must
// never import this package.
package replay
