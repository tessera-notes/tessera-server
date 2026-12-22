// Package ids creates and checks the random ids used across the protocol.
package ids

import (
	"crypto/rand"
	"encoding/base64"
	"regexp"
)

var pattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// New returns 16 random bytes as unpadded base64url (22 characters).
func New() string { return Random(16) }

// Random returns n random bytes as unpadded base64url.
func Random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Valid reports whether s has the shape of an id.
func Valid(s string) bool { return pattern.MatchString(s) }
