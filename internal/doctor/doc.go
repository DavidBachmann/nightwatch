// Package doctor checks a Nightwatch deployment from the inside and proves
// that each part reaches only what the design allows.
//
// Each role runs on its own host:
//
//   - investigator, inside the investigator Sprite: its model connector is
//     connected, the gateway lists no connector beyond the model and the Fly
//     private network, the evidence service answers, a public host does not
//     resolve, and the model connector still answers through the gateway.
//   - notifier, inside the notifier Sprite: the connectors that its config
//     names are connected, the gateway lists no other connector, the
//     evidence service does not answer, a public host does not resolve, and
//     its connectors still answer through the gateway.
//   - watchman, on the Watchman Machine: the Sprites token wakes each Sprite
//     through its URL but cannot run commands, each Sprite refuses a request
//     signed for the other one, and the evidence service accepts Watchman's
//     token.
//   - org, on the operator's computer: every connector whose access admits a
//     Nightwatch Sprite is one that Sprite's role uses, and it admits that
//     Sprite alone. Connectors that admit no Nightwatch Sprite stay out of
//     the report. Each Nightwatch Sprite has the egress policy that
//     nightwatch setup writes.
//
// Every check ends as PASS, WARN or FAIL, and WARN and FAIL carry a one-line
// next step. A report with any FAIL has failed.
//
// The checks reach the outside world only through the interfaces in Deps,
// so tests replace each of them with a fake. The package never prints a
// token, a key or a response body.
package doctor
