// Command nightwatch runs the Nightwatch components. Each component is a
// subcommand.
//
//	nightwatch watchman -config path.json
//
// The watchman subcommand runs the always-on rule engine. It reads non-secret
// settings from the JSON config file and secrets from the environment
// variables that the file names.
package main
