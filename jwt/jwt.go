// Package jwt verifies the two kinds of JSON Web Tokens our services get:
//
//   - Site tokens, which the sites, myaccount among them, sign for a user,
//     and the user's browser sends. See NewSiteTokenVerifier.
//   - Service tokens, which the StackAuthService (auth-service) signs for a
//     service that calls another. See NewServiceTokenVerifier.
//
// Both are signed with Ed25519, and nothing else is accepted. The parsing is
// go-jose's. This package adds what go-jose leaves to its user: the algorithm
// name "Ed25519", the claims that must be there, and fetching the keys.
//
// What a valid token gives access to is for each service to decide.
package jwt

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"

	"github.com/gyldendalsolutions/go-foundation/env"
)

// The names an Ed25519 signature goes by in a token's alg header. RFC 9864
// replaces the first, which does not say which curve is used, with the second.
const (
	EdDSA   = "EdDSA"
	Ed25519 = "Ed25519"
)

// StackAuthService is the iss of service tokens.
const StackAuthService = "StackAuthService"

// SiteAudience is the aud the sites give their tokens.
const SiteAudience = "InternetbookServices"

// SiteIssuers are the iss values of site tokens: the site's installation type.
var SiteIssuers = []string{"internetbook", "myaccount", "iquiz"}

// restrictionsClaim lists what a service token may not be used for.
const restrictionsClaim = "systime.rst"

// maxTokenLength bounds what is decoded before the signature is checked. Real
// tokens are a few hundred bytes.
const maxTokenLength = 16 << 10

// leeway is how far the clock of whoever signed a token may be off, for exp, nbf
// and iat alike. It is what auth-service allows as well. Clients renew their
// tokens minutes before they expire, and do not depend on it.
const leeway = 30 * time.Second

// Verifier verifies one of the two kinds of tokens. The rules are the same in
// every service, and cannot be changed by one: a service that seems to need
// another rule has a client that should be fixed. Which audiences and
// issuers it accepts is its own configuration. The zero value accepts nothing.
type Verifier struct {
	// Now is the clock, for tests; nil is time.Now.
	Now func() time.Time

	keys       []ed25519.PublicKey
	published  *PublishedKeys
	algorithms []jose.SignatureAlgorithm
	audiences  []string
	issuers    []string
	// site is whether these are site tokens, which must have authns, and may do
	// without a kid.
	site bool
}

// AudiencesFrom reads JWT_ALLOWED_AUDIENCES, a JSON list of the aud values the
// service accepts, or is fallback when it is not set. Setting it replaces
// fallback, so to add one, the list must have the usual ones as well.
func AudiencesFrom(r *env.Reader, fallback ...string) []string {
	return listFrom(r, "JWT_ALLOWED_AUDIENCES", fallback)
}

// IssuersFrom reads JWT_ALLOWED_ISSUERS, the same for iss.
func IssuersFrom(r *env.Reader, fallback ...string) []string {
	return listFrom(r, "JWT_ALLOWED_ISSUERS", fallback)
}

func listFrom(r *env.Reader, name string, fallback []string) []string {
	items := r.Strings(name, fallback)
	if len(items) == 0 {
		r.Fail(name, errors.New("is an empty list, which would refuse every token"))
	}
	return items
}

// SiteTokens is which site tokens a service accepts.
type SiteTokens struct {
	// Keys are fixed keys. A token is accepted when any of them made its
	// signature, so keys can be rotated by configuring both for a while.
	Keys []ed25519.PublicKey
	// Published are more keys, from a JWKS; nil for none. They are only asked
	// for when none of Keys fits.
	Published *PublishedKeys
	// Audiences and Issuers are the aud and iss values accepted, normally
	// SiteAudience and SiteIssuers. See AudiencesFrom and IssuersFrom.
	Audiences, Issuers []string
}

// NewSiteTokenVerifier verifies the tokens the sites sign for users.
//
// Two things are accepted only because the sites' tokens need them, as
// ServiceJWTHelper in systime_common_php makes them: the alg name EdDSA, and
// that there is no kid. Remove each when the sites have changed.
func NewSiteTokenVerifier(accept SiteTokens) *Verifier {
	return &Verifier{keys: accept.Keys, published: accept.Published, audiences: accept.Audiences,
		issuers: accept.Issuers, site: true, algorithms: []jose.SignatureAlgorithm{EdDSA, Ed25519}}
}

// ServiceTokens is which service tokens a service accepts.
type ServiceTokens struct {
	// Published are the StackAuthService's keys.
	Published *PublishedKeys
	// Audiences and Issuers are the aud and iss values accepted, normally the
	// service's own name and StackAuthService. See AudiencesFrom and IssuersFrom.
	Audiences, Issuers []string
}

// NewServiceTokenVerifier verifies the tokens the StackAuthService signs for
// calls to this service. Check Claims.Restricted as well.
func NewServiceTokenVerifier(accept ServiceTokens) *Verifier {
	return &Verifier{published: accept.Published, audiences: accept.Audiences, issuers: accept.Issuers,
		algorithms: []jose.SignatureAlgorithm{Ed25519}}
}

// Claims are what a verified token says.
type Claims struct {
	Subject  string
	Issuer   string
	Audience []string
	Expiry   time.Time

	raw map[string]json.RawMessage
}

// Decode reads any claim into a value, as encoding/json does. A claim that is
// not there is an error.
func (c *Claims) Decode(name string, into any) error {
	raw, ok := c.raw[name]
	if !ok {
		return fmt.Errorf("claim %q is missing", name)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("claim %q: %w", name, err)
	}
	return nil
}

// Restricted is whether a service token has a restriction (systime.rst) that is
// not among allowed. One that cannot be understood counts as restricted.
func (c *Claims) Restricted(allowed ...string) bool {
	if _, ok := c.raw[restrictionsClaim]; !ok {
		return false
	}
	var restrictions []*string
	if err := c.Decode(restrictionsClaim, &restrictions); err != nil || restrictions == nil {
		return true
	}
	return slices.ContainsFunc(restrictions, func(name *string) bool {
		return name == nil || !slices.Contains(allowed, *name)
	})
}

// Bearer is the token in a request's Authorization header, or "" when there is
// none.
func Bearer(r *http.Request) string {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// Verify checks a token's signature and claims. The errors are for the log:
// they do not contain the token, but tell more than its sender should know.
// ErrNoKeys is in the error when the token could not be checked.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	if len(token) > maxTokenLength {
		return nil, errors.New("the token is too long")
	}
	// go-jose, as encoding/base64, skips line breaks.
	if strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("the token has a line break in it")
	}
	parsed, err := josejwt.ParseSigned(token, v.algorithms)
	if err != nil {
		return nil, err
	}
	header := parsed.Headers[0]
	// No extension is understood here, and RFC 7515 has a token that names a
	// critical one refused. go-jose understands one, b64.
	if _, ok := header.ExtraHeaders["crit"]; ok {
		return nil, errors.New("unsupported critical header")
	}
	if header.KeyID == "" && !v.site {
		return nil, errors.New("the token has no kid")
	}
	key, err := v.signer(ctx, parsed, header.KeyID)
	if err != nil {
		return nil, err
	}

	var standard josejwt.Claims
	var raw map[string]json.RawMessage
	if err := parsed.Claims(key, &standard, &raw); err != nil {
		return nil, fmt.Errorf("claims: %w", err)
	}
	return v.check(standard, raw)
}

// signer is the key that made the token's signature.
func (v *Verifier) signer(ctx context.Context, token *josejwt.JSONWebToken, kid string) (verificationKey, error) {
	signed := func(keys []ed25519.PublicKey) verificationKey {
		for _, key := range keys {
			if token.Claims(verificationKey(key)) == nil {
				return verificationKey(key)
			}
		}
		return nil
	}
	if key := signed(v.keys); key != nil {
		return key, nil
	}
	if v.published == nil {
		return nil, errors.New("bad signature")
	}
	published, err := v.published.Get(ctx, kid)
	if err != nil {
		return nil, err
	}
	if len(published) == 0 {
		return nil, fmt.Errorf("no key %q is published", kid)
	}
	if key := signed(published); key != nil {
		return key, nil
	}
	return nil, errors.New("bad signature")
}

func (v *Verifier) check(standard josejwt.Claims, raw map[string]json.RawMessage) (*Claims, error) {
	// go-jose accepts a token that never expires, also when exp is null.
	if standard.Expiry == nil || standard.IssuedAt == nil {
		return nil, errors.New("exp or iat is missing")
	}
	claims := &Claims{Subject: standard.Subject, Issuer: standard.Issuer, Audience: standard.Audience,
		Expiry: standard.Expiry.Time(), raw: raw}
	if claims.Issuer == "" || claims.Subject == "" {
		return nil, errors.New("iss or sub is missing")
	}
	if v.site {
		var authns string
		if err := claims.Decode("authns", &authns); err != nil {
			return nil, err
		}
		if authns == "" {
			return nil, errors.New("authns is empty")
		}
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	if !slices.Contains(v.issuers, claims.Issuer) {
		return nil, errors.New("the token is from another issuer")
	}
	// Compared here, as go-jose takes no audiences to be no requirement.
	if !slices.ContainsFunc(claims.Audience, func(audience string) bool {
		return audience != "" && slices.Contains(v.audiences, audience)
	}) {
		return nil, errors.New("the token is for another audience")
	}
	if err := standard.ValidateWithLeeway(josejwt.Expected{Time: now()}, leeway); err != nil {
		return nil, err
	}
	return claims, nil
}

// verificationKey has go-jose verify Ed25519 signatures under both their names:
// by itself it only knows EdDSA. The token cannot choose another kind of
// signature, whatever its alg says.
type verificationKey ed25519.PublicKey

func (k verificationKey) VerifyPayload(payload, signature []byte, algorithm jose.SignatureAlgorithm) error {
	if algorithm != EdDSA && algorithm != Ed25519 {
		return errors.New("unexpected algorithm")
	}
	if len(k) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(k), payload, signature) {
		return errors.New("bad signature")
	}
	return nil
}
