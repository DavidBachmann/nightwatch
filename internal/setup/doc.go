// Package setup takes an operator from a Fly.io account to a working
// Nightwatch deployment in one guided run: Fly apps and volumes, secrets,
// Sprites with their labels and egress policies, the Watchman Sprites
// token, the Fly private network connection, rendered configs, deploys, the
// Sprite services, the connectors, the doctor and an opt-in test email.
//
// Setup is a list of steps. Each step checks what exists and, after one
// confirmation, applies what is missing. The plan screen is the result of
// every check, so a second run shows only "exists" lines and changes
// nothing.
//
// Setup reaches the outside world only through the Fly, Sprites, Prompter
// and Builder interfaces and one HTTP client, so tests replace each of them
// with a fake. It keeps every secret in memory, feeds secrets to the fly
// CLI on standard input, and never prints a token, a key or a response
// body.
package setup
