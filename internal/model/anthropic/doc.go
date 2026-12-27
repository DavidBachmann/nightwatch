// Package anthropic is a model.Provider for the Claude Messages API, built on
// the official Go SDK.
//
// In a Sprite, the client calls the Anthropic connector through the gateway
// and sends no credential: the gateway adds it. The client turns off every
// SDK default that reads the environment, so an API key, auth token, profile,
// base URL or custom header in the environment never reaches a request. A
// transport guard also removes credential headers in gateway mode, and
// gateway calls never go through a proxy from HTTP_PROXY.
//
// The client sends no thinking setting, no sampling parameters and no forced
// tool choice, because current Claude models reject them. It sends signed
// reasoning blocks back unchanged in a tool loop, through model.Replay.
// Server-side refusal fallback goes only to the one fallback model that the
// config approves for the requested model.
//
// This package never reads a key from the environment and never sends a
// credential in gateway mode.
package anthropic
