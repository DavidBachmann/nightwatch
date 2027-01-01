// Package flylogs fetches the stored logs of one Fly app over Fly's HTTP
// logs API and writes them in the shape of fly logs --json, which
// observe.ReadFile accepts.
//
// The API is GET /api/v1/apps/{app}/logs on api.fly.io. Fly documents it,
// keeps about seven days of logs and does not officially support it. Its
// next_token is a time in Unix nanoseconds, and an answer holds the lines
// after that time. A cursor that is a time has one limit: when more lines
// share one exact time than a page holds, Fly leaves out the others, and
// nothing in the answer shows it.
//
// The package must never put the token, a line or the body of an answer in an
// error. It sends the token to one host over TLS and follows no redirect.
// Only a loopback address, for tests, takes plain HTTP. The lines are private
// application logs: the caller decides where they go.
package flylogs
