// Package replay turns a private capture of the detector's operator pages into
// public frames for a read-only replay, and the public frames into a
// static site. nightwatch demo publish and nightwatch demo render use it.
//
// The public types hold only approved information: counts, bounded times,
// states and tones from fixed sets, case IDs, evidence IDs, labels from
// fixed sets, and the display names that the publisher passes in. A
// session or an account of a sign-in case shows only by a replay-local
// name, such as "Session 3" or "Account 1", through a mapping that stays
// with the publisher. An operation shows only when the publisher's route
// list holds it. Every sentence comes from a fixed template of this
// package, filled with typed values. No public type embeds a detector
// type, a map or raw JSON, so a new field of a detector view never reaches
// a public frame on its own. A field that always stays empty, such as a
// rationale or a link, is not part of the public types at all.
//
// The converters copy approved fields one by one and check each value.
// They return an error for a value that they cannot prove safe, such as an
// unknown state or an ID of another form. They never copy free text: no
// model text, no evidence data, no operator name, no delivery destination,
// no error text, no Sprite name, no model ID and no name from the detector's
// config. The detector's words about a followed session are parsed against a
// strict pattern and written again from their parts. The notifier's lines
// in the case timeline give only the time of an answer, the email it
// answered and whether the email route sent it. A replay tells only a
// request surge of the followed key or a surge of failed sign-ins.
//
// The operator names the case to publish, and it must be the capture's
// case. Every frame shows that case or no case. The publisher drops an
// earlier case from the live view before the capture's case appears, and
// refuses a capture whose live view moves to another case afterwards. It
// leaves out a live frame whose window lies before the case's window. It
// also refuses a capture whose live view never shows the case, and one
// whose end does not show one agreed final state of the case, unless the
// operator allows it.
//
// The site renderer reads only the public files, as regular files within
// fixed bounds, checks each against its hash, and reads each strictly into
// its public type, in the canonical form that the publisher writes. Then
// it converts each frame again from the frame read back into the detector's
// view, and refuses a frame that the converter would not write byte for
// byte. It also checks the index against the frames, the case of every
// frame, the windows of the live frames, the end of the run and the
// sign-in story. The publisher runs the same check before it writes. The
// renderer fills the detector's demo templates through the detector's exported
// render functions, builds the Activity entries from the public frames
// with fixed templates, and refuses a site whose pages, frames or visible
// About text name an operation outside the route list. Both stay within
// the budgets of budget.go.
//
// This package may import the detector's exported view types. The detector must
// never import this package.
package replay
