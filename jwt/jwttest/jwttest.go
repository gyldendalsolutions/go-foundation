// Package jwttest signs tokens and publishes keys in tests, in the place of
// myaccount and the StackAuthService.
package jwttest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gyldendalsolutions/go-foundation/jwt"
)

// Key is a signing key with a kid.
type Key struct {
	ID      string
	Private ed25519.PrivateKey
}

// NewKey generates a key.
func NewKey(t testing.TB, id string) *Key {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Key{ID: id, Private: private}
}

// Public is the key's public half.
func (k *Key) Public() ed25519.PublicKey { return k.Private.Public().(ed25519.PublicKey) }

// PEM is the public half as JWT_PUBLIC_KEYS has it.
func (k *Key) PEM(t testing.TB) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// JWK is the public half as a JWKS has it.
func (k *Key) JWK() map[string]any {
	return map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": k.ID, "use": "sig", "alg": jwt.Ed25519,
		"x": encode(k.Public())}
}

// SiteClaims are the claims of a site token for a user, as ServiceJWTHelper in
// systime_common_php makes them: valid for eight hours, from two seconds ago.
func SiteClaims(userID, myAccountID string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{"iss": "internetbook", "aud": jwt.SiteAudience, "sub": userID, "authns": myAccountID,
		"iat": now, "nbf": now - 2, "exp": now + 8*3600, "user": userID, "groups": []string{"1", "2"}}
}

// SiteToken is a site token as the sites sign them now: with alg EdDSA, and
// without a kid.
func (k *Key) SiteToken(t testing.TB, userID, myAccountID string) string {
	t.Helper()
	return k.Sign(t, SiteClaims(userID, myAccountID), map[string]any{"typ": "JWT", "alg": jwt.EdDSA, "kid": nil})
}

// ServiceClaims are the claims of a service token for audience, valid for an
// hour.
func ServiceClaims(audience string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{"iss": jwt.StackAuthService, "aud": audience, "sub": "a-client", "iat": now, "exp": now + 3600}
}

// ServiceToken is a service token for audience.
func (k *Key) ServiceToken(t testing.TB, audience string) string {
	t.Helper()
	return k.Sign(t, ServiceClaims(audience), nil)
}

// Sign signs claims. The header has alg Ed25519 and the key's kid, unless
// header says otherwise: a nil value there removes a member.
func (k *Key) Sign(t testing.TB, claims, header map[string]any) string {
	t.Helper()
	members := map[string]any{"alg": jwt.Ed25519, "kid": k.ID}
	maps.Copy(members, header)
	maps.DeleteFunc(members, func(_ string, value any) bool { return value == nil })
	headerJSON, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return k.SignRaw(string(headerJSON), string(claimsJSON))
}

// SignRaw signs a header and claims as they are, right or wrong.
func (k *Key) SignRaw(header, claims string) string {
	signed := encode([]byte(header)) + "." + encode([]byte(claims))
	return signed + "." + encode(ed25519.Sign(k.Private, []byte(signed)))
}

func encode(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

// Server publishes a JWKS at its URL.
type Server struct {
	*httptest.Server
	// Failing answers every fetch with a 503.
	Failing atomic.Bool

	mu       sync.Mutex
	document any
	fetches  atomic.Int64
}

// NewServer publishes the public halves of keys, until the test is over.
func NewServer(t testing.TB, keys ...*Key) *Server {
	s := &Server{}
	s.Publish(keys...)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.fetches.Add(1)
		if s.Failing.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(s.document)
	}))
	t.Cleanup(s.Close)
	return s
}

// Publish replaces the keys.
func (s *Server) Publish(keys ...*Key) {
	jwks := []any{}
	for _, key := range keys {
		jwks = append(jwks, key.JWK())
	}
	s.PublishDocument(map[string]any{"keys": jwks})
}

// PublishDocument replaces the whole document, right or wrong.
func (s *Server) PublishDocument(document any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.document = document
}

// Fetches is how many times the document was asked for.
func (s *Server) Fetches() int { return int(s.fetches.Load()) }
