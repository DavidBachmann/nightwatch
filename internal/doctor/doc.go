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
//     names are connected, an optional archive can be read, Slack lets the
//     bot read the channel when questions are on, the gateway
//     lists no other connector, the evidence service does not answer, a public host does not resolve, and
//     its connectors still answer through the gateway.
//   - responder, inside the responder Sprite with containment: the gateway
//     lists no connector but the Fly private network, each admin port in
//     its config answers and refuses an unsigned action, the evidence
//     service refuses a call without a case grant, and a public host does
//     not resolve.
//   - detector, on the detector Machine: the Sprites token wakes each Sprite
//     through its URL but cannot run commands, each Sprite refuses a request
//     signed for the other one, and the evidence service accepts the detector's
//     token.
//   - org, on the operator's computer: every connector whose access admits a
//     Nightwatch Sprite is one that Sprite's role uses, and it admits that
//     Sprite alone. Connectors that admit no Nightwatch Sprite stay out of
//     the report. Each Nightwatch Sprite has the egress policy that
//     nightwatch setup writes. The evidence app and, with the demo, the demo
//     app each have a Flycast address and no public IP address.
//
// CheckPublicSprite is not a role of nightwatch doctor. nightwatch demo
// check-sprite runs it on the owner's computer, and it reads only the
// Sprites API: the public replay Sprite belongs to the given organization,
// carries no label, has a spend limit and runs only its http service. No
// connector, Fly private network connection or service grant admits it,
// and its egress policy denies every domain.
//
// With containment, the investigator and the responder share one network
// path, so the investigator role also checks that the admin port refuses
// its unsigned action, and the notifier role that it does not reach the
// admin port.
//
// Every check ends as PASS, WARN or FAIL, and WARN and FAIL carry a one-line
// next step. A report with any FAIL has failed.
//
// The checks reach the outside world only through the interfaces in Deps,
// so tests replace each of them with a fake. The package never prints a
// token, a key or a response body.
package doctor
