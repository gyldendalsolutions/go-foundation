package jwt_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gyldendalsolutions/go-foundation/env"
	"github.com/gyldendalsolutions/go-foundation/jwt"
	"github.com/gyldendalsolutions/go-foundation/jwt/jwttest"
)

const audience = "TaskRegister"

// with is claims with changes; a nil value removes one.
func with(claims, changes map[string]any) map[string]any {
	changed := maps.Clone(claims)
	maps.Copy(changed, changes)
	maps.DeleteFunc(changed, func(_ string, value any) bool { return value == nil })
	return changed
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func quiet() jwt.KeysOptions { return jwt.KeysOptions{Logger: slog.New(slog.DiscardHandler)} }

func TestSiteTokens(t *testing.T) {
	old, current, other := jwttest.NewKey(t, "old"), jwttest.NewKey(t, "current"), jwttest.NewKey(t, "current")
	keys, err := jwt.ParsePublicKeys([]string{old.PEM(t), current.PEM(t)})
	if err != nil {
		t.Fatal(err)
	}
	verifier := jwt.NewSiteTokenVerifier(jwt.SiteTokens{Keys: keys, Audiences: []string{jwt.SiteAudience}, Issuers: jwt.SiteIssuers})
	for name, token := range map[string]string{
		"as signed now": current.SiteToken(t, "123", "SYSTIMEMYACCOUNT"),
		"the old key":   old.SiteToken(t, "123", "SYSTIMEMYACCOUNT"),
		"a clock ahead of ours": current.Sign(t, with(jwttest.SiteClaims("123", "SYSTIMEMYACCOUNT"),
			map[string]any{"iat": time.Now().Unix() + 20}), nil),
		"with the new name and a kid": current.Sign(t, jwttest.SiteClaims("123", "SYSTIMEMYACCOUNT"),
			map[string]any{"typ": "JWT"}),
	} {
		claims, err := verifier.Verify(t.Context(), token)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var authns string
		if err := claims.Decode("authns", &authns); err != nil || claims.Subject != "123" || authns != "SYSTIMEMYACCOUNT" {
			t.Errorf("%s: %+v %q %v", name, claims, authns, err)
		}
	}
	if _, err := verifier.Verify(t.Context(), other.SiteToken(t, "123", "x")); err == nil {
		t.Error("accepted another key's signature")
	}
	for name, empty := range map[string]any{"iss": "", "sub": "", "aud": []string{}, "authns": ""} {
		if _, err := verifier.Verify(t.Context(), current.Sign(t, with(jwttest.SiteClaims("123", "x"), map[string]any{name: empty}), nil)); err == nil {
			t.Errorf("accepted with an empty %s", name)
		}
	}
	for name, change := range map[string]map[string]any{"another audience": {"aud": "SolrProxy"}, "a numeric authns": {"authns": 1},
		"a numeric sub": {"sub": 1}} {
		if _, err := verifier.Verify(t.Context(), current.Sign(t, with(jwttest.SiteClaims("123", "x"), change), nil)); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	for name, seconds := range map[string]int64{"exp": -40, "nbf": 40, "iat": 40} {
		claims := with(jwttest.SiteClaims("123", "x"), map[string]any{name: time.Now().Unix() + seconds})
		if _, err := verifier.Verify(t.Context(), current.Sign(t, claims, nil)); err == nil {
			t.Errorf("accepted with an %s %d seconds away", name, seconds)
		}
	}
	for _, name := range []string{"exp", "iat", "iss", "aud", "sub", "authns"} {
		claims := jwttest.SiteClaims("123", "x")
		if _, err := verifier.Verify(t.Context(), current.Sign(t, with(claims, map[string]any{name: nil}), nil)); err == nil {
			t.Errorf("accepted without %s", name)
		}
		token := current.SignRaw(`{"alg":"EdDSA"}`, `{"exp":9999999999,"iat":1,"iss":"i","aud":"InternetbookServices","sub":"s","authns":"n","`+name+`":null}`)
		if _, err := verifier.Verify(t.Context(), token); err == nil {
			t.Errorf("accepted with %s twice, the last null", name)
		}
		null := jwttest.SiteClaims("123", "x")
		null[name] = nil
		if _, err := verifier.Verify(t.Context(), current.Sign(t, null, nil)); err == nil {
			t.Errorf("accepted with %s null", name)
		}
	}
}

func TestFixedKeysDoNotNeedThePublishedOnes(t *testing.T) {
	fixed, published := jwttest.NewKey(t, "fixed"), jwttest.NewKey(t, "published")
	server := jwttest.NewServer(t, published)
	verifier := jwt.NewSiteTokenVerifier(jwt.SiteTokens{Keys: []ed25519.PublicKey{fixed.Public()},
		Published: jwt.NewPublishedKeys(server.URL, quiet()), Audiences: []string{jwt.SiteAudience}, Issuers: jwt.SiteIssuers})
	if _, err := verifier.Verify(t.Context(), fixed.SiteToken(t, "1", "x")); err != nil || server.Fetches() != 0 {
		t.Errorf("%v, %d fetches", err, server.Fetches())
	}
	// Without a kid, every published key is tried.
	if _, err := verifier.Verify(t.Context(), published.SiteToken(t, "1", "x")); err != nil || server.Fetches() != 1 {
		t.Errorf("%v, %d fetches", err, server.Fetches())
	}
}

func serviceVerifier(t *testing.T, keys ...*jwttest.Key) (*jwt.Verifier, *jwttest.Server, *clock) {
	t.Helper()
	server, c := jwttest.NewServer(t, keys...), &clock{now: time.Now()}
	options := quiet()
	options.Now = c.Now
	return jwt.NewServiceTokenVerifier(jwt.ServiceTokens{Published: jwt.NewPublishedKeys(server.URL, options),
		Audiences: []string{audience}, Issuers: []string{jwt.StackAuthService}}), server, c
}

func TestServiceTokens(t *testing.T) {
	key := jwttest.NewKey(t, "blue")
	verifier, _, _ := serviceVerifier(t, key)
	valid := jwttest.ServiceClaims(audience)
	now := time.Now().Unix()
	for name, claims := range map[string]map[string]any{
		"as issued":             valid,
		"one of more audiences": with(valid, map[string]any{"aud": []string{"Other", audience}}),
		"expired 20 s ago":      with(valid, map[string]any{"exp": now - 20}),
		"issued in 20 s":        with(valid, map[string]any{"iat": now + 20}),
		"valid from in 20 s":    with(valid, map[string]any{"nbf": now + 20}),
		"with fractions":        with(valid, map[string]any{"exp": float64(now) + 60.5}),
	} {
		if claims, err := verifier.Verify(t.Context(), key.Sign(t, claims, nil)); err != nil || claims.Restricted() {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, claims := range map[string]map[string]any{
		"another audience":  with(valid, map[string]any{"aud": "Other"}),
		"no audience":       with(valid, map[string]any{"aud": nil}),
		"an empty audience": with(valid, map[string]any{"aud": []string{}}),
		"another issuer":    with(valid, map[string]any{"iss": "Other"}),
		"no issuer":         with(valid, map[string]any{"iss": nil}),
		"no sub":            with(valid, map[string]any{"sub": nil}),
		"no iat":            with(valid, map[string]any{"iat": nil}),
		"no exp":            with(valid, map[string]any{"exp": nil}),
		"exp as a string":   with(valid, map[string]any{"exp": "9999999999"}),
		"expired 40 s ago":  with(valid, map[string]any{"exp": now - 40}),
		"issued in 40 s":    with(valid, map[string]any{"iat": now + 40}),
		"valid in 40 s":     with(valid, map[string]any{"nbf": now + 40}),
	} {
		if _, err := verifier.Verify(t.Context(), key.Sign(t, claims, nil)); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestAVerifierWithoutRulesAcceptsNothing(t *testing.T) {
	key := jwttest.NewKey(t, "blue")
	_, server, _ := serviceVerifier(t, key)
	keys := jwt.NewPublishedKeys(server.URL, quiet())
	for name, verifier := range map[string]*jwt.Verifier{
		"the zero value":    {},
		"no keys":           jwt.NewSiteTokenVerifier(jwt.SiteTokens{Audiences: []string{jwt.SiteAudience}, Issuers: jwt.SiteIssuers}),
		"no audience":       jwt.NewServiceTokenVerifier(jwt.ServiceTokens{Published: keys, Issuers: []string{jwt.StackAuthService}}),
		"no issuer":         jwt.NewServiceTokenVerifier(jwt.ServiceTokens{Published: keys, Audiences: []string{audience}}),
		"an empty audience": jwt.NewServiceTokenVerifier(jwt.ServiceTokens{Published: keys, Audiences: []string{""}, Issuers: []string{jwt.StackAuthService}}),
	} {
		for _, claims := range []map[string]any{jwttest.SiteClaims("1", "x"), jwttest.ServiceClaims(""), jwttest.ServiceClaims(audience)} {
			if _, err := verifier.Verify(t.Context(), key.Sign(t, claims, nil)); err == nil {
				t.Errorf("%s: accepted %v", name, claims)
			}
		}
	}
}

// Audiences and issuers are configured the same way, for both kinds of tokens.
func TestConfiguredAudiencesAndIssuers(t *testing.T) {
	key := jwttest.NewKey(t, "blue")
	published := jwt.NewPublishedKeys(jwttest.NewServer(t, key).URL, quiet())
	for claim, variable := range map[string]string{"aud": "JWT_ALLOWED_AUDIENCES", "iss": "JWT_ALLOWED_ISSUERS"} {
		for _, tc := range []struct {
			value    string
			accepted []string
			refused  []string
		}{
			{"", []string{"Usual"}, []string{"New", "Other", ""}},
			{`["Usual","New"]`, []string{"Usual", "New"}, []string{"Other", ""}},
			{`["New"]`, []string{"New"}, []string{"Usual", "Other", ""}},
		} {
			r := env.New(func(name string) string { return map[string]string{variable: tc.value}[name] })
			audiences, issuers := jwt.AudiencesFrom(r, "Usual"), jwt.IssuersFrom(r, "Usual")
			if err := r.Err(); err != nil {
				t.Fatal(err)
			}
			site := jwt.NewSiteTokenVerifier(jwt.SiteTokens{Keys: []ed25519.PublicKey{key.Public()}, Audiences: audiences, Issuers: issuers})
			service := jwt.NewServiceTokenVerifier(jwt.ServiceTokens{Published: published, Audiences: audiences, Issuers: issuers})
			check := func(value string, want bool) {
				claims := with(jwttest.SiteClaims("1", "x"), map[string]any{"aud": "Usual", "iss": "Usual"})
				claims[claim] = value
				token := key.Sign(t, claims, nil)
				_, siteErr := site.Verify(t.Context(), token)
				_, serviceErr := service.Verify(t.Context(), token)
				if siteErr == nil != want || serviceErr == nil != want {
					t.Errorf("%s=%s: %q: %v, %v", variable, tc.value, value, siteErr, serviceErr)
				}
			}
			for _, value := range tc.accepted {
				check(value, true)
			}
			for _, value := range tc.refused {
				check(value, false)
			}
		}
		for _, value := range []string{"[]", `[""]`, "New", `"New"`, "null"} {
			r := env.New(func(name string) string { return map[string]string{variable: value}[name] })
			jwt.AudiencesFrom(r, "Usual")
			jwt.IssuersFrom(r, "Usual")
			if r.Err() == nil {
				t.Errorf("accepted %s=%s", variable, value)
			}
		}
	}
}

func TestMalformedAndForgedTokens(t *testing.T) {
	key, stranger := jwttest.NewKey(t, "blue"), jwttest.NewKey(t, "blue")
	verifier, _, _ := serviceVerifier(t, key)
	claims := jwttest.ServiceClaims(audience)
	valid := key.Sign(t, claims, nil)
	if _, err := verifier.Verify(t.Context(), valid); err != nil {
		t.Fatal(err)
	}
	header, rest, _ := strings.Cut(valid, ".")
	payload, signature, _ := strings.Cut(rest, ".")
	encode := base64.RawURLEncoding.EncodeToString
	// The classic: the public key, which everyone has, as an HMAC secret.
	signed := encode([]byte(`{"alg":"HS256","kid":"blue"}`)) + "." + payload
	mac := hmac.New(sha256.New, key.Public())
	mac.Write([]byte(signed))

	for name, token := range map[string]string{
		"empty":                       "",
		"no JWT":                      "abc",
		"two segments":                header + "." + payload,
		"four segments":               valid + ".x",
		"another key's signature":     stranger.Sign(t, claims, nil),
		"another payload":             header + "." + encode([]byte(`{"sub":"admin"}`)) + "." + signature,
		"no signature":                header + "." + payload + ".",
		"alg none":                    encode([]byte(`{"alg":"none","kid":"blue"}`)) + "." + payload + ".",
		"HMAC with the public key":    signed + "." + encode(mac.Sum(nil)),
		"the name EdDSA":              key.Sign(t, claims, map[string]any{"alg": jwt.EdDSA}),
		"no alg":                      key.Sign(t, claims, map[string]any{"alg": nil}),
		"an unknown kid":              key.Sign(t, claims, map[string]any{"kid": "green"}),
		"no kid":                      key.Sign(t, claims, map[string]any{"kid": nil}),
		"a numeric kid":               key.Sign(t, claims, map[string]any{"kid": 1}),
		"an unknown critical header":  key.Sign(t, claims, map[string]any{"crit": []string{"x"}, "x": 1}),
		"the critical header b64":     key.Sign(t, claims, map[string]any{"crit": []string{"b64"}, "b64": true}),
		"a line break":                valid[:20] + "\n" + valid[20:],
		"padding":                     header + "=." + payload + "." + signature,
		"a line break at the end":     valid + "\n",
		"claims that are not JSON":    key.SignRaw(`{"alg":"Ed25519","kid":"blue"}`, "x"),
		"claims that are a list":      key.SignRaw(`{"alg":"Ed25519","kid":"blue"}`, "[]"),
		"claims that are null":        key.SignRaw(`{"alg":"Ed25519","kid":"blue"}`, "null"),
		"a megabyte":                  key.Sign(t, with(claims, map[string]any{"x": strings.Repeat("x", 1<<20)}), nil),
		"JSON serialisation of a JWS": `{"payload":"` + payload + `","protected":"` + header + `","signature":"` + signature + `"}`,
	} {
		if _, err := verifier.Verify(t.Context(), token); err == nil {
			t.Errorf("accepted: %s", name)
		} else if len(token) > 100 && strings.Contains(err.Error(), payload) {
			t.Errorf("%s: the error has the token in it", name)
		}
	}
}

func TestRestrictions(t *testing.T) {
	key := jwttest.NewKey(t, "blue")
	verifier, _, _ := serviceVerifier(t, key)
	for _, tc := range []struct {
		claim               string
		none, allowReadOnly bool // Whether it is restricted.
	}{
		{`["ReadOnly"]`, true, false},
		{`["ReadOnly","Other"]`, true, true},
		{`[]`, false, false},
		{`"ReadOnly"`, true, true},
		{`null`, true, true},
		{`[null]`, true, true},
		{`{}`, true, true},
	} {
		token := key.SignRaw(`{"alg":"Ed25519","kid":"blue"}`,
			`{"iss":"StackAuthService","aud":"TaskRegister","sub":"s","iat":1,"exp":9999999999,"systime.rst":`+tc.claim+`}`)
		claims, err := verifier.Verify(t.Context(), token)
		if err != nil {
			t.Fatal(err)
		}
		if claims.Restricted() != tc.none || claims.Restricted("ReadOnly") != tc.allowReadOnly {
			t.Errorf("%s: %v, allowing ReadOnly %v", tc.claim, claims.Restricted(), claims.Restricted("ReadOnly"))
		}
	}
}

func TestBearer(t *testing.T) {
	for header, want := range map[string]string{"Bearer abc": "abc", "bearer  abc ": "abc", "Basic abc": "", "Bearer": "",
		"": "", "abc": ""} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", header)
		if got := jwt.Bearer(r); got != want {
			t.Errorf("%q: %q", header, got)
		}
	}
}

func TestParsePublicKeyRefuses(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	for _, document := range []string{"", "abc", "-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----\n",
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))} {
		if _, err := jwt.ParsePublicKeys([]string{document}); err == nil {
			t.Errorf("accepted %q", document)
		}
	}
}

func TestKeysAreFetchedOnceAnHour(t *testing.T) {
	key := jwttest.NewKey(t, "blue")
	verifier, server, c := serviceVerifier(t, key)
	verify := func() error {
		_, err := verifier.Verify(t.Context(), key.ServiceToken(t, audience))
		return err
	}
	for range 3 {
		if err := verify(); err != nil {
			t.Fatal(err)
		}
	}
	if server.Fetches() != 1 {
		t.Errorf("%d fetches", server.Fetches())
	}
	c.Advance(time.Hour)
	if err := verify(); err != nil || server.Fetches() != 2 {
		t.Errorf("after an hour: %v, %d fetches", err, server.Fetches())
	}
}

func TestANewKeyIsFetchedButNotForEveryToken(t *testing.T) {
	blue, green := jwttest.NewKey(t, "blue"), jwttest.NewKey(t, "green")
	verifier, server, c := serviceVerifier(t, blue)
	verify := func(key *jwttest.Key) error {
		_, err := verifier.Verify(t.Context(), key.ServiceToken(t, audience))
		return err
	}
	if err := verify(blue); err != nil {
		t.Fatal(err)
	}
	server.Publish(blue, green)
	for range 3 {
		if verify(green) == nil {
			t.Error("fetched again at once")
		}
	}
	c.Advance(5 * time.Minute)
	if err := verify(green); err != nil || server.Fetches() != 2 {
		t.Errorf("%v, %d fetches", err, server.Fetches())
	}
	server.Publish(green)
	c.Advance(time.Hour)
	if err := verify(green); err != nil {
		t.Error(err)
	}
	if verify(blue) == nil {
		t.Error("a withdrawn key is still accepted")
	}
}

func TestFailedFetchesKeepTheKnownKeys(t *testing.T) {
	key := jwttest.NewKey(t, "blue")
	elsewhere := jwttest.NewServer(t, jwttest.NewKey(t, "green"))
	for name, fail := range map[string]func(*jwttest.Server){
		"an error":     func(s *jwttest.Server) { s.Failing.Store(true) },
		"no JWKS":      func(s *jwttest.Server) { s.PublishDocument([]string{"x"}) },
		"no keys":      func(s *jwttest.Server) { s.Publish() },
		"no answer":    func(s *jwttest.Server) { s.Close() },
		"a huge reply": func(s *jwttest.Server) { s.PublishDocument(strings.Repeat("x", 2<<20)) },
		"a redirect": func(s *jwttest.Server) {
			s.Config.Handler = http.RedirectHandler(elsewhere.URL, http.StatusFound)
		},
	} {
		verifier, server, c := serviceVerifier(t, key)
		verify := func() error {
			_, err := verifier.Verify(t.Context(), key.ServiceToken(t, audience))
			return err
		}
		if err := verify(); err != nil {
			t.Fatal(err)
		}
		fail(server)
		c.Advance(24 * time.Hour)
		if err := verify(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if elsewhere.Fetches() != 0 {
		t.Error("followed a redirect")
	}
}

func TestWithoutAnyKeysItRetriesSoon(t *testing.T) {
	key := jwttest.NewKey(t, "blue")
	verifier, server, c := serviceVerifier(t, key)
	server.Failing.Store(true)
	verify := func() error {
		_, err := verifier.Verify(t.Context(), key.ServiceToken(t, audience))
		return err
	}
	for range 3 {
		if err := verify(); !errors.Is(err, jwt.ErrNoKeys) {
			t.Error(err)
		}
	}
	if server.Fetches() != 1 {
		t.Errorf("%d fetches", server.Fetches())
	}
	server.Failing.Store(false)
	c.Advance(10 * time.Second)
	if err := verify(); err != nil {
		t.Error(err)
	}
}

func TestOnlyEd25519SigningKeysAreUsed(t *testing.T) {
	good, bad := jwttest.NewKey(t, "good"), jwttest.NewKey(t, "bad")
	jwks := []any{"x", nil, 1, good.JWK()}
	for i, change := range []map[string]any{
		{"kty": "EC"}, {"crv": "Ed448"}, {"crv": "X25519"}, {"alg": "HS256"}, {"alg": "EdDSA"}, {"alg": nil}, {"use": "enc"}, {"use": nil}, {"d": "abc"}, {"x": "abc"},
		{"x": nil}, {"x": bad.JWK()["x"].(string) + "="}, {"kid": 1}, {"kid": nil},
	} {
		if _, ok := change["kid"]; !ok {
			change["kid"] = string(rune('a' + i))
		}
		jwks = append(jwks, with(bad.JWK(), change))
	}
	server := jwttest.NewServer(t)
	server.PublishDocument(map[string]any{"keys": jwks})
	keys, err := jwt.NewPublishedKeys(server.URL, quiet()).Get(t.Context(), "")
	if err != nil || len(keys) != 1 || !keys[0].Equal(good.Public()) {
		t.Errorf("%d keys, %v", len(keys), err)
	}
}

func TestConcurrentRequestsFetchOnce(t *testing.T) {
	key := jwttest.NewKey(t, "blue")
	_, server, _ := serviceVerifier(t, key)
	keys := jwt.NewPublishedKeys(server.URL, quiet())
	var group sync.WaitGroup
	for range 50 {
		group.Go(func() {
			// Whoever triggers the fetch may give up without failing the others.
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if got, err := keys.Get(ctx, "blue"); err != nil || len(got) != 1 {
				t.Error(got, err)
			}
		})
	}
	group.Wait()
	if server.Fetches() != 1 {
		t.Errorf("%d fetches", server.Fetches())
	}
}
