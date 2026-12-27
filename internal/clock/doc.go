// Package clock provides the system clock and a fake clock for tests.
//
// Code that needs the time takes a clock value instead of calling time.Now.
// This package is the only place that reads the system clock.
package clock
