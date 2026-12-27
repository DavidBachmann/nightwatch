// Package openrouter is a model.Provider for the OpenRouter chat completions
// API, which is OpenAI-compatible.
//
// In a Sprite, the client calls the OpenRouter connector through the gateway
// and sends no credential: the gateway adds it. Gateway calls never go
// through a proxy from HTTP_PROXY. Every request pins routing to
// the requested model: it forbids provider fallbacks and providers that keep
// prompts, requires providers to support every parameter, and never sends a
// list of fallback models.
//
// This package never sends an Authorization header in gateway mode and never
// reads a key from the environment. Dev mode sends a key only when the caller
// passes one, and only to a direct HTTPS URL.
package openrouter
