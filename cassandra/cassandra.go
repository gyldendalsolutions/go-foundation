// Package cassandra connects to a service's tables in Cassandra.
//
// Production talks to Amazon Keyspaces; local development and the tests talk
// to a ScyllaDB container. Nothing above this package knows the difference -
// it is plain CQL - so a move to a self-hosted Cassandra is a change of
// connection settings, not of code.
package cassandra

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
)

// Connect opens a session on the cluster. It is held for the life of the
// process: connecting is a cluster handshake and TLS per host, and the driver
// caches prepared statements on the session.
func Connect(ctx context.Context, settings Settings) (*gocql.Session, error) {
	cluster, err := NewCluster(ctx, settings)
	if err != nil {
		return nil, err
	}
	return cluster.CreateSession()
}

// NewCluster is the driver configuration for settings.
func NewCluster(ctx context.Context, settings Settings) (*gocql.ClusterConfig, error) {
	cluster := gocql.NewCluster(settings.ContactPoints...)
	cluster.Port = settings.Port
	// Pinned rather than negotiated. Keyspaces speaks native protocol v4 and
	// nothing newer, and negotiating down is a failed startup message followed
	// by a reconnect. Cassandra and Scylla both accept v4.
	cluster.ProtoVersion = 4
	// So that what was written can be read straight after, also through another
	// pod. Keyspaces writes at LOCAL_QUORUM regardless and offers ONE,
	// LOCAL_ONE and LOCAL_QUORUM for reads, so this is the strongest there is
	// and the only one that pairs with the write side.
	cluster.Consistency = gocql.LocalQuorum
	// Write timestamps come from the server, not this process's clock. The
	// server timestamps the write of a lightweight transaction from its Paxos
	// ballot. Were an earlier, plain insert of the row stamped by a client clock
	// running even a millisecond ahead, its values would outrank the
	// transaction's, which would silently not stick. Keyspaces ignores client
	// timestamps anyway, unless a table opts in.
	cluster.DefaultTimestamp = false
	cluster.PoolConfig.HostSelectionPolicy = HostSelectionPolicy(settings.LocalDC)

	if settings.SSL {
		tlsConfig, err := TLSConfig(settings)
		if err != nil {
			return nil, err
		}
		cluster.SslOpts = &gocql.SslOptions{Config: tlsConfig, EnableHostVerification: !tlsConfig.InsecureSkipVerify}
	}

	switch settings.AuthMode {
	case AuthPlaintext:
		cluster.Authenticator = gocql.PasswordAuthenticator{Username: settings.Username, Password: settings.Password}
	case AuthSigV4:
		// No explicit credentials: the SDK's default chain picks up the IRSA
		// web identity token in a pod, and caches and renews what it gets.
		aws, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(settings.Region))
		if err != nil {
			return nil, fmt.Errorf("AWS configuration: %w", err)
		}
		cluster.Authenticator = SigV4{Region: settings.Region, Credentials: aws.Credentials}
	}
	return cluster, nil
}

// HostSelectionPolicy is round-robin unless a datacentre is named.
//
// AWS recommends round-robin for Keyspaces because the rows in system.peers
// there are load balancers rather than nodes, so a topology-aware policy would
// be routing on fiction. A self-hosted cluster is the opposite case, and sets
// CASSANDRA_LOCAL_DC.
func HostSelectionPolicy(localDC string) gocql.HostSelectionPolicy {
	if localDC != "" {
		return gocql.DCAwareRoundRobinPolicy(localDC)
	}
	return gocql.RoundRobinHostPolicy()
}

// TLSConfig verifies the cluster's certificate chain against CASSANDRA_CA_BUNDLE,
// or the system roots, which carry the Amazon Root CAs Keyspaces chains to.
//
// The hostname check needs explaining. The driver connects to every node it
// discovers by address, so a check against the address would fail every
// connection. But every Keyspaces node in a region presents one certificate,
// for cassandra.<region>.amazonaws.com, so when there is a single named
// contact point every connection is checked against that name, and the check
// is both correct and meaningful. A cluster reached by several names, or by
// bare IP, gets the certificate-chain check only.
func TLSConfig(settings Settings) (*tls.Config, error) {
	roots, err := rootCAs(settings.CABundle)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if len(settings.ContactPoints) == 1 && net.ParseIP(settings.ContactPoints[0]) == nil {
		tlsConfig.ServerName = settings.ContactPoints[0]
		return tlsConfig, nil
	}
	// Chain only. InsecureSkipVerify turns off Go's own verification, which
	// always includes the hostname, so the chain is verified here instead.
	tlsConfig.InsecureSkipVerify = true
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("the server presented no certificate")
		}
		intermediates := x509.NewCertPool()
		for _, certificate := range state.PeerCertificates[1:] {
			intermediates.AddCert(certificate)
		}
		_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: intermediates, CurrentTime: time.Now(),
		})
		return err
	}
	return tlsConfig, nil
}

func rootCAs(bundle string) (*x509.CertPool, error) {
	if bundle == "" {
		return x509.SystemCertPool()
	}
	pool, err := readBundle(bundle)
	if err != nil {
		return nil, fmt.Errorf("CASSANDRA_CA_BUNDLE: %w", err)
	}
	return pool, nil
}
