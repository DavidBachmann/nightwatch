// Package model defines the provider-neutral interface that the Guard and the
// Expert use to call a language model.
//
// It owns the request and response types, the errors that callers branch on,
// and the price table that budget checks use before a call. Adapters in the
// subpackages translate these types to one provider's wire format.
//
// This package never performs I/O and never holds a credential. Production
// adapters reach a model only through the Sprites connector gateway, which adds
// the credential (see package connector).
package model
