package cassandra

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/gyldendalsolutions/go-foundation/env"
)

// The response cassandra-sigv4 (the Python plugin this replaces) computes for
// the same credentials, nonce and time:
//
//	_generate_signature(b"0123456789abcdef0123456789abcdef",
//	                    datetime(2026, 11, 21, 12, 34, 56, 789000), credentials, "eu-west-1")
func TestSigV4MatchesThePythonPlugin(t *testing.T) {
	credentials := aws.Credentials{AccessKeyID: "AKIDEXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", SessionToken: "session-token"}
	auth := SigV4{
		Region:      "eu-west-1",
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil }),
		Now:         func() time.Time { return time.Date(2026, 11, 21, 12, 34, 56, 789_000_000, time.UTC) },
	}
	initial, signer, err := auth.Challenge([]byte("com.amazonaws.cassandra.auth.SigV4Authenticator"))
	if err != nil || string(initial) != "SigV4\x00\x00" {
		t.Fatalf("%q %v", initial, err)
	}
	response, next, err := signer.Challenge([]byte("nonce=0123456789abcdef0123456789abcdef,extra"))
	if err != nil || next != nil {
		t.Fatal(err)
	}
	want := "signature=d118fcc9fece791d8b4fc9884eb8b27b390e674be86a1d1ca8deb3bc06932226," +
		"access_key=AKIDEXAMPLE,amzdate=2026-11-21T12:34:56.789Z,session_token=session-token"
	if string(response) != want {
		t.Errorf("%s", response)
	}
}

func TestSigV4WithoutANonce(t *testing.T) {
	for _, challenge := range []string{"", "nonce=short", "something else"} {
		if _, err := extractNonce([]byte(challenge)); err == nil {
			t.Errorf("%q", challenge)
		}
	}
}

func TestHostSelection(t *testing.T) {
	// Keyspaces gets round-robin; naming a datacentre selects a topology-aware policy.
	if policy := fmt.Sprintf("%T", HostSelectionPolicy("")); !strings.Contains(policy, "roundRobin") {
		t.Errorf("%s", policy)
	}
	if policy := fmt.Sprintf("%T", HostSelectionPolicy("dc1")); !strings.Contains(policy, "dcAware") {
		t.Errorf("%s", policy)
	}
}

func TestASingleNamedHostIsVerifiedByHostname(t *testing.T) {
	host := "cassandra.eu-west-1.amazonaws.com"
	tlsConfig, err := TLSConfig(Settings{ContactPoints: []string{host}})
	if err != nil || tlsConfig.ServerName != host || tlsConfig.InsecureSkipVerify || tlsConfig.VerifyConnection != nil {
		t.Errorf("%v %+v", err, tlsConfig)
	}
}

func TestOtherwiseTheChainIsVerifiedWithoutTheHostname(t *testing.T) {
	for _, hosts := range [][]string{{"10.0.0.1"}, {"::1"}, {"a.example.invalid", "b.example.invalid"}} {
		tlsConfig, err := TLSConfig(Settings{ContactPoints: hosts})
		if err != nil || tlsConfig.ServerName != "" || !tlsConfig.InsecureSkipVerify || tlsConfig.VerifyConnection == nil {
			t.Errorf("%v: %v %+v", hosts, err, tlsConfig)
		}
	}
}

// What InsecureSkipVerify leaves out is the hostname, and only that: a server
// whose certificate does not chain to the bundle is still refused.
func TestTheChainOnlyCheckStillChecksTheChain(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(bundle, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	address := server.Listener.Addr().String()

	// The test server's certificate does not name 10.0.0.1: only the chain is checked.
	trusting, err := TLSConfig(Settings{ContactPoints: []string{"10.0.0.1"}, CABundle: bundle})
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := tls.Dial("tcp", address, trusting); err != nil {
		t.Errorf("trusted chain refused: %v", err)
	} else {
		conn.Close()
	}

	untrusting, err := TLSConfig(Settings{ContactPoints: []string{"10.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := tls.Dial("tcp", address, untrusting); err == nil {
		conn.Close()
		t.Error("untrusted chain accepted")
	}
}

func TestABundleWithoutCertificates(t *testing.T) {
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(bundle, []byte("-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := TLSConfig(Settings{ContactPoints: []string{"h"}, CABundle: bundle}); err == nil {
		t.Error("accepted")
	}
}

func TestCluster(t *testing.T) {
	cluster, err := NewCluster(context.Background(), Settings{
		ContactPoints: []string{"127.0.0.1"}, Port: 9042, AuthMode: AuthPlaintext, Username: "u", Password: "p",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cluster.Port != 9042 || cluster.ProtoVersion != 4 || cluster.Consistency != gocql.LocalQuorum || cluster.DefaultTimestamp ||
		cluster.SslOpts != nil {
		t.Errorf("%+v", cluster)
	}
	if auth, ok := cluster.Authenticator.(gocql.PasswordAuthenticator); !ok || auth.Username != "u" || auth.Password != "p" {
		t.Errorf("%#v", cluster.Authenticator)
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	cluster, err = NewCluster(context.Background(), Settings{
		ContactPoints: []string{"cassandra.eu-west-1.amazonaws.com"}, Port: 9142, AuthMode: AuthSigV4, SSL: true,
		Region: "eu-west-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if auth, ok := cluster.Authenticator.(SigV4); !ok || auth.Region != "eu-west-1" {
		t.Errorf("%#v", cluster.Authenticator)
	}
	if cluster.SslOpts == nil || !cluster.SslOpts.EnableHostVerification ||
		cluster.SslOpts.Config.ServerName != "cassandra.eu-west-1.amazonaws.com" {
		t.Errorf("%+v", cluster.SslOpts)
	}
}

func TestKeyspaceStatement(t *testing.T) {
	for _, tc := range []struct {
		settings Settings
		want     string
	}{
		{Settings{Keyspace: "k", AuthMode: AuthSigV4}, "{'class': 'SingleRegionStrategy'}"},
		{Settings{Keyspace: "k", AuthMode: AuthNone}, "{'class': 'NetworkTopologyStrategy', 'datacenter1': 1}"},
		{Settings{Keyspace: "k", AuthMode: AuthNone, LocalDC: "dc1"}, "{'class': 'NetworkTopologyStrategy', 'dc1': 1}"},
	} {
		if got := KeyspaceStatement(tc.settings); got != "CREATE KEYSPACE IF NOT EXISTS k WITH REPLICATION = "+tc.want {
			t.Errorf("%s", got)
		}
	}
}

func TestSettingsFrom(t *testing.T) {
	read := func(variables map[string]string) (Settings, error) {
		r := env.New(func(name string) string { return variables[name] })
		return SettingsFrom(r), r.Err()
	}
	got, err := read(map[string]string{"CASSANDRA_KEYSPACE": "k", "AWS_REGION": "eu-west-1"})
	want := Settings{Keyspace: "k", ContactPoints: []string{"cassandra.eu-west-1.amazonaws.com"}, Port: 9142,
		AuthMode: AuthSigV4, Region: "eu-west-1", SSL: true}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Keyspaces: %+v %v", got, err)
	}
	local := map[string]string{"CASSANDRA_KEYSPACE": "k", "CASSANDRA_CONTACT_POINTS": `["a","b"]`, "CASSANDRA_PORT": "9042",
		"CASSANDRA_AUTH_MODE": "None", "CASSANDRA_SSL": "false", "CASSANDRA_LOCAL_DC": " dc1 "}
	got, err = read(local)
	want = Settings{Keyspace: "k", ContactPoints: []string{"a", "b"}, Port: 9042, AuthMode: AuthNone, LocalDC: "dc1"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("a local container: %+v %v", got, err)
	}
	for name, value := range map[string]string{"CASSANDRA_KEYSPACE": "", "CASSANDRA_CONTACT_POINTS": "a,b", "CASSANDRA_PORT": "65536",
		"CASSANDRA_AUTH_MODE": "plaintext", "CASSANDRA_SSL": "maybe", "CASSANDRA_CA_BUNDLE": "/does/not/exist"} {
		changed := maps.Clone(local)
		changed[name] = value
		if _, err := read(changed); err == nil || !strings.Contains(err.Error(), name+": ") {
			t.Errorf("%s=%s: %v", name, value, err)
		}
	}
	for _, name := range []string{"CASSANDRA_CONTACT_POINTS", "CASSANDRA_AUTH_MODE"} {
		changed := maps.Clone(local)
		delete(changed, name)
		if _, err := read(changed); err == nil || !strings.Contains(err.Error(), "AWS_REGION: ") {
			t.Errorf("without %s or a region: %v", name, err)
		}
	}
}
