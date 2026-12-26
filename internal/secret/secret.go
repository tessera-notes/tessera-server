// Package secret hashes and checks secrets the server must never store in
// plain form: client auth keys, recovery proofs, the setup code and tokens.
package secret

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/argon2"
)

// MaxConcurrent caps simultaneous Argon2id runs (64 MiB each), so a burst of
// logins or sign-ups cannot exhaust the server's memory; others wait.
const MaxConcurrent = 2

var (
	slots    = make(chan struct{}, MaxConcurrent)
	active   atomic.Int32
	peakMu   sync.Mutex
	peakSeen int32
)

func idKey(value, salt []byte) []byte {
	slots <- struct{}{}
	n := active.Add(1)
	peakMu.Lock()
	if n > peakSeen {
		peakSeen = n
	}
	peakMu.Unlock()
	defer func() {
		active.Add(-1)
		<-slots
	}()
	return argon2.IDKey(value, salt, passes, memKiB, threads, keyLen)
}

func peak() int32 {
	peakMu.Lock()
	defer peakMu.Unlock()
	return peakSeen
}

func resetPeak() {
	peakMu.Lock()
	peakSeen = 0
	peakMu.Unlock()
}

const (
	memKiB  = 64 * 1024
	passes  = 1
	threads = 4
	keyLen  = 32
)

var enc = base64.RawURLEncoding

// Hash returns "salt.hash" with Argon2id (64 MiB, 1 pass, 4 threads).
func Hash(value []byte) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	return enc.EncodeToString(salt) + "." + enc.EncodeToString(idKey(value, salt))
}

// Verify checks value against a Hash result in constant time. An empty or
// malformed stored value still costs one Argon2id run, so timing does not
// reveal whether an account exists.
func Verify(value []byte, stored string) bool {
	salt, want := make([]byte, 16), make([]byte, keyLen)
	parts := strings.SplitN(stored, ".", 2)
	ok := len(parts) == 2
	if ok {
		s, err1 := enc.DecodeString(parts[0])
		w, err2 := enc.DecodeString(parts[1])
		ok = err1 == nil && err2 == nil && len(s) == 16 && len(w) == keyLen
		if ok {
			salt, want = s, w
		}
	}
	got := idKey(value, salt)
	return subtle.ConstantTimeCompare(got, want) == 1 && ok
}

// TokenHash is the stored form of a session token: SHA-256, base64url.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return enc.EncodeToString(sum[:])
}

// SignupCodeHash is the stored form of a sign-up code: SHA-256 of the code
// in capitals without spaces or dashes, base64url. A code carries 128 random
// bits, so a fast hash is enough.
func SignupCodeHash(code string) string {
	code = strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(code))
	return TokenHash(code)
}
