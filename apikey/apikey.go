// Package apikey checks the API keys clients send, by default as X-API-Key.
package apikey

import (
	"crypto/sha256"
	"crypto/subtle"
)

// Header is the header a client sends its key in.
const Header = "X-API-Key"

// Keys are the keys that are accepted. The zero value accepts none.
type Keys struct {
	digests [][sha256.Size]byte
}

// New accepts keys, typically API_KEYS as env.Reader.Strings reads it. An empty
// key is never accepted.
func New(keys []string) Keys {
	var k Keys
	for _, key := range keys {
		if key != "" {
			k.digests = append(k.digests, sha256.Sum256([]byte(key)))
		}
	}
	return k
}

// Empty is whether no key is accepted, which is worth a warning at startup.
func (k Keys) Empty() bool { return len(k.digests) == 0 }

// Valid is whether key is one of the keys. Every key is compared, as a digest
// and in constant time, so the time it takes tells nothing about the keys, not
// even their lengths.
func (k Keys) Valid(key string) bool {
	digest := sha256.Sum256([]byte(key))
	match := 0
	for i := range k.digests {
		match |= subtle.ConstantTimeCompare(digest[:], k.digests[i][:])
	}
	return match == 1
}
