package jwt

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// How long keys are used before they are fetched again.
	maxAge = time.Hour
	// How often a token with an unknown kid, or a failed fetch, may lead to
	// another fetch.
	minRefresh = 5 * time.Minute
	// The same while no keys are known at all.
	retryInterval = 10 * time.Second
	fetchTimeout  = 5 * time.Second
	// A JWKS is a few kilobytes; anything far larger is not one.
	maxDocumentBytes = 1 << 20
)

// ErrNoKeys is wrapped by the error for a token that could not be checked
// because the published keys could not be fetched. The token may well be valid.
var ErrNoKeys = errors.New("the published keys are not available")

// PublishedKeys are the Ed25519 keys published as a JWKS (RFC 7517) at a URL.
//
// They are fetched when first needed and kept for an hour, and fetched again
// when a token names a key that is not known, at most every five minutes, so
// that tokens naming made-up keys cannot cause a stream of requests. A failed
// fetch keeps the keys already known: the publisher being down must not stop
// tokens it has already issued.
type PublishedKeys struct {
	url     string
	options KeysOptions
	client  *http.Client

	// Held across a fetch, so concurrent misses make one request.
	fetching sync.Mutex

	mu          sync.RWMutex
	keys        map[string]ed25519.PublicKey
	fetchedAt   time.Time
	attemptedAt time.Time
}

// KeysOptions may all be left out.
type KeysOptions struct {
	// Logger is told of failed fetches; nil is slog.Default().
	Logger *slog.Logger
	// Now is the clock, for tests; nil is time.Now.
	Now func() time.Time
}

// NewPublishedKeys fetches keys from url, which must come from the service's
// configuration and never from a token.
func NewPublishedKeys(url string, options KeysOptions) *PublishedKeys {
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &PublishedKeys{url: url, options: options, client: &http.Client{
		Timeout: fetchTimeout,
		// A redirect is a failed fetch: the keys come from the configured URL
		// or not at all.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Get is the keys that may have signed a token naming kid: the one with that
// name, or every key for a token that names none. No key of that name is not an
// error; ErrNoKeys is that there are no keys at all.
func (p *PublishedKeys) Get(ctx context.Context, kid string) ([]ed25519.PublicKey, error) {
	keys, current, err := p.lookup(kid)
	if current {
		return keys, nil
	}
	// While another request refreshes keys that have become old, they are
	// still good enough. Without a key, this one has to wait.
	if len(keys) == 0 {
		p.fetching.Lock()
	} else if !p.fetching.TryLock() {
		return keys, nil
	}
	defer p.fetching.Unlock()
	// Another request may have refreshed the keys while this one waited.
	if keys, current, err = p.lookup(kid); current || !p.mayFetch() {
		return keys, err
	}
	p.refresh(ctx)
	keys, _, err = p.lookup(kid)
	return keys, err
}

// lookup is the keys for kid, and whether that answer can stand without a fetch.
func (p *PublishedKeys) lookup(kid string) (keys []ed25519.PublicKey, current bool, err error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.keys) == 0 {
		return nil, false, ErrNoKeys
	}
	fresh := p.options.Now().Sub(p.fetchedAt) < maxAge
	if kid == "" {
		return slices.Collect(maps.Values(p.keys)), fresh, nil
	}
	if key, known := p.keys[kid]; known {
		return []ed25519.PublicKey{key}, fresh, nil
	}
	return nil, false, nil
}

func (p *PublishedKeys) mayFetch() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	interval := minRefresh
	if len(p.keys) == 0 {
		interval = retryInterval
	}
	return p.attemptedAt.IsZero() || p.options.Now().Sub(p.attemptedAt) >= interval
}

func (p *PublishedKeys) refresh(ctx context.Context) {
	attempted := p.options.Now()
	keys, err := p.fetch(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.attemptedAt = attempted
	if err != nil {
		p.options.Logger.WarnContext(ctx, "could not fetch the published JWT keys; keeping the known ones",
			"url", p.url, "known", len(p.keys), "error", err)
		return
	}
	p.keys = keys
	p.fetchedAt = attempted
}

func (p *PublishedKeys) fetch(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	// Not cancelled with the request that happened to trigger it: others may
	// be waiting for its result.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return nil, err
	}
	response, err := p.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", response.Status)
	}
	document, err := io.ReadAll(io.LimitReader(response.Body, maxDocumentBytes+1))
	if err != nil {
		return nil, err
	}
	if len(document) > maxDocumentBytes {
		return nil, errors.New("the JWKS is too large")
	}
	return parseKeySet(document)
}

// parseKeySet is the usable keys in a JWKS, by kid. Other keys in it are
// ignored, one at a time: go-jose's JSONWebKeySet fails altogether on a single
// key it does not know the type of. A document without any usable key is an
// error, so that it counts as a failed fetch and the known keys are kept.
func parseKeySet(document []byte) (map[string]ed25519.PublicKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(document, &set); err != nil {
		return nil, fmt.Errorf("not a JWKS: %w", err)
	}
	keys := map[string]ed25519.PublicKey{}
	for _, item := range set.Keys {
		var jwk struct {
			Kid, Kty, Crv, Alg, Use, X string
			D                          json.RawMessage
		}
		if json.Unmarshal(item, &jwk) != nil {
			continue
		}
		// As auth-service publishes them. The curve decides the kind of
		// signature, so a key's alg has no reason to be the old name, EdDSA.
		if jwk.Kid == "" || jwk.Kty != "OKP" || jwk.Crv != "Ed25519" || jwk.D != nil ||
			jwk.Alg != Ed25519 || jwk.Use != "sig" {
			continue
		}
		key, err := base64.RawURLEncoding.Strict().DecodeString(jwk.X)
		if err == nil && len(key) == ed25519.PublicKeySize && !strings.ContainsAny(jwk.X, "\r\n") {
			keys[jwk.Kid] = key
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("the JWKS has no usable Ed25519 key")
	}
	return keys, nil
}

// ParsePublicKey reads an Ed25519 public key from a PEM document.
func ParsePublicKey(document string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(document))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("not a PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("not a valid public key")
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}
	return key, nil
}

// ParsePublicKeys is ParsePublicKey for a list, such as JWT_PUBLIC_KEYS.
func ParsePublicKeys(documents []string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for i, document := range documents {
		key, err := ParsePublicKey(document)
		if err != nil {
			return nil, fmt.Errorf("item %d: %w", i, err)
		}
		keys = append(keys, key)
	}
	return keys, nil
}
