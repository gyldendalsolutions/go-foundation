package cassandra

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/gyldendalsolutions/go-foundation/env"
)

// The values CASSANDRA_AUTH_MODE accepts.
const (
	// AuthSigV4 is AWS credentials, for Amazon Keyspaces.
	AuthSigV4 = "sigv4"
	// AuthPlaintext is a username and password.
	AuthPlaintext = "plaintext"
	// AuthNone is for a local container.
	AuthNone = "none"
)

var authModes = []string{AuthSigV4, AuthPlaintext, AuthNone}

// Settings are how to reach the cluster.
type Settings struct {
	// Keyspace is what separates environments. It belongs to Terraform in a
	// deployment, which also owns the tables.
	Keyspace string
	// ContactPoints are the hosts to connect to.
	ContactPoints []string
	// Port is 9142 for Keyspaces, which only speaks TLS, and 9042 for a local
	// container.
	Port int
	// AuthMode is AuthSigV4, AuthPlaintext or AuthNone. Username and Password
	// are for AuthPlaintext, and Region, the AWS region, for AuthSigV4.
	AuthMode string
	Username string
	Password string
	Region   string
	SSL      bool
	// CABundle is a PEM file to verify the cluster against. Empty is the
	// system's roots, which have the Amazon Root CAs that Keyspaces chains to.
	CABundle string
	// LocalDC names a datacentre, which selects a topology-aware load balancing
	// policy: right for a self-hosted cluster, wrong for Keyspaces.
	LocalDC string
}

// SettingsFrom reads the CASSANDRA_* variables. Without any but
// CASSANDRA_KEYSPACE and AWS_REGION, they are for Keyspaces in that region.
func SettingsFrom(r *env.Reader) Settings {
	trimmed := func(name, fallback string) string { return strings.TrimSpace(r.String(name, fallback)) }
	s := Settings{
		Keyspace:      r.Required("CASSANDRA_KEYSPACE"),
		ContactPoints: r.Strings("CASSANDRA_CONTACT_POINTS", nil),
		Port:          int(r.Int("CASSANDRA_PORT", 9142, 1)),
		AuthMode:      strings.ToLower(trimmed("CASSANDRA_AUTH_MODE", AuthSigV4)),
		Username:      r.String("CASSANDRA_USERNAME", ""),
		Password:      r.String("CASSANDRA_PASSWORD", ""),
		Region:        trimmed("AWS_REGION", ""),
		SSL:           r.Bool("CASSANDRA_SSL", true),
		CABundle:      trimmed("CASSANDRA_CA_BUNDLE", ""),
		LocalDC:       trimmed("CASSANDRA_LOCAL_DC", ""),
	}
	if s.Port > 65535 {
		r.Fail("CASSANDRA_PORT", fmt.Errorf("%d is not a port", s.Port))
	}
	if !slices.Contains(authModes, s.AuthMode) {
		r.Fail("CASSANDRA_AUTH_MODE", fmt.Errorf("%q is not one of %s", s.AuthMode, strings.Join(authModes, ", ")))
	}
	if s.AuthMode == AuthPlaintext && (s.Username == "" || s.Password == "") {
		r.Fail("CASSANDRA_AUTH_MODE", errors.New("plaintext needs both CASSANDRA_USERNAME and CASSANDRA_PASSWORD"))
	}
	if s.Region == "" && (s.AuthMode == AuthSigV4 || len(s.ContactPoints) == 0) {
		r.Fail("AWS_REGION", errors.New("is not set, and Amazon Keyspaces needs it"))
	}
	if len(s.ContactPoints) == 0 {
		// Every region answers on this name.
		s.ContactPoints = []string{"cassandra." + s.Region + ".amazonaws.com"}
	}
	if s.CABundle != "" {
		if _, err := readBundle(s.CABundle); err != nil {
			r.Fail("CASSANDRA_CA_BUNDLE", err)
		}
	}
	return s
}

func readBundle(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("no certificates in %s", path)
	}
	return pool, nil
}

// KeyspaceStatement creates the settings' keyspace if it does not exist, for
// local development and tests. In a deployment it belongs to Terraform.
//
// Keyspaces manages replication itself and accepts only SingleRegionStrategy
// (or NetworkTopologyStrategy for a multi-region keyspace). Elsewhere it is
// NetworkTopologyStrategy with a single replica, and not SimpleStrategy:
// Cassandra refuses LOCAL_QUORUM, which NewCluster sets, for a keyspace whose
// strategy is not topology-aware.
func KeyspaceStatement(settings Settings) string {
	replication := "{'class': 'SingleRegionStrategy'}"
	if settings.AuthMode != AuthSigV4 {
		datacenter := settings.LocalDC
		if datacenter == "" {
			datacenter = "datacenter1"
		}
		replication = fmt.Sprintf("{'class': 'NetworkTopologyStrategy', '%s': 1}", datacenter)
	}
	return fmt.Sprintf("CREATE KEYSPACE IF NOT EXISTS %s WITH REPLICATION = %s", settings.Keyspace, replication)
}
