// Package connector finds Sprites connectors and checks the URLs that model
// clients may call.
//
// A connector holds a third-party credential for the organization. A Sprite
// reaches the provider through the connector gateway at
// http://sprite.internal/v1/gateway/<provider>/<connection-id>/, and the
// gateway adds the credential. This package asks `sprite-env connectors find`
// for a connector's gateway base URL and turns every other outcome into an
// error that tells the operator what to do.
//
// This package never reads, stores or sends a credential. It must never accept
// a model URL outside the gateway unless the caller selects ModeDev.
package connector
