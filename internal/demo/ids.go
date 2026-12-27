package demo

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// requestIDPattern is the X-Request-Id form the analytics API accepts from
// a client. Anything else gets a server ID.
var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// jobIDPattern bounds the job IDs that the backfill accepts.
var jobIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// newRequestID returns a random version 4 UUID.
func newRequestID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return formatUUID(b)
}

// runKeySize is the length of a backfill run key in bytes.
const runKeySize = 32

// backfillRequestID returns the X-Request-Id that a backfill crawl sends for
// one attempt at one page in its minute. The ID is an HMAC under the run's
// secret key, so only the crawl shards and the receipt signer can compute
// it. The job ID alone reveals nothing.
func backfillRequestID(runKey []byte, minute time.Time, page, attempt int) string {
	mac := hmac.New(sha256.New, runKey)
	fmt.Fprintf(mac, "nightwatch-demo-backfill-v2\n%s\n%d\n%d", minute.UTC().Format(time.RFC3339), page, attempt)
	var b [16]byte
	copy(b[:], mac.Sum(nil))
	// Version 8 marks a custom UUID.
	b[6] = b[6]&0x0f | 0x80
	b[8] = b[8]&0x3f | 0x80
	return formatUUID(b)
}

// ParseRunKey decodes a base64 backfill run key.
func ParseRunKey(s string) ([]byte, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("run key is not base64")
	}
	if len(key) != runKeySize {
		return nil, fmt.Errorf("run key has %d bytes, want %d", len(key), runKeySize)
	}
	return key, nil
}

func formatUUID(b [16]byte) string {
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:], b[10:])
	return string(out[:])
}
