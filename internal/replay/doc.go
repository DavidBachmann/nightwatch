// Package replay turns a private capture of Watchman's operator pages into
// public frames for a read-only replay, and the public frames into a
// static site. nightwatch demo publish and nightwatch demo render use it.
//
// The public types hold only approved information: counts, bounded times,
// states and tones from fixed sets, case IDs, evidence IDs, labels from
// fixed sets, and the display names that the publisher passes in. The
// session and account references of a sign-in case are public only in the
// demo app's synthetic forms, and an operation only when the publisher's
// route list holds it. Every sentence comes from a fixed template of this
// package, filled with typed values. No public type embeds a Watchman
// type, a map or raw JSON, so a new field of a Watchman view never reaches
// a public frame on its own.
//
// The converters copy approved fields one by one and check each value.
// They return an error for a value that they cannot prove safe, such as an
// unknown state or an ID of another form. They never copy free text: no
// model text, no evidence data, no operator name, no delivery destination,
// no error text, no Sprite name, no model ID and no name from Watchman's
// config. Watchman's words about a followed session are parsed against a
// strict pattern and written again from their parts.
//
// The site renderer reads only the public files, checks each against its
// hash and its public type, and fills Watchman's demo templates through
// Watchman's exported render functions. It builds the Activity entries
// from the public frames with fixed templates, and refuses a site whose
// pages or frames name an operation outside the route list.
//
// This package may import Watchman's exported view types. Watchman must
// never import this package.
package replay
