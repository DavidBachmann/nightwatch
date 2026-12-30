// Package config loads and validates the detector's JSON config file.
//
// The file holds non-secret settings. It names environment variables for
// secrets, and Load reads them, so Fly secrets can supply them. The package
// reports every problem it finds at once. It must never log or print a
// secret value.
package config
