// Package cassandratest gives tests a session on a real Cassandra: a Scylla
// container, locally and in CI.
//
//	docker run --rm -d -p 9042:9042 scylladb/scylla:2026.3.1 \
//	    --smp 1 --memory 1G --overprovisioned 1 --developer-mode 1
//
// There is deliberately no fake. What our services depend on is whether
// lightweight transactions apply and how clustering keys order rows, which is
// just what a fake gets wrong. Scylla is not Amazon Keyspaces either, so check
// what depends on Keyspaces' own behaviour there.
package cassandratest

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"

	"github.com/gyldendalsolutions/go-foundation/cassandra"
)

// PageSize is the page size of the sessions: small, so that reads of a few rows
// cross page boundaries, as large ones do in production.
const PageSize = 5

var (
	mu       sync.Mutex
	sessions = map[string]*gocql.Session{}
	failures = map[string]error{}
)

// Settings are how to reach keyspace on the test database, which is on
// 127.0.0.1:9042 unless CASSANDRA_TEST_HOST and CASSANDRA_TEST_PORT say otherwise.
func Settings(t testing.TB, keyspace string) cassandra.Settings {
	t.Helper()
	s := cassandra.Settings{Keyspace: keyspace, ContactPoints: []string{"127.0.0.1"}, Port: 9042, AuthMode: cassandra.AuthNone}
	if host := os.Getenv("CASSANDRA_TEST_HOST"); host != "" {
		s.ContactPoints[0] = host
	}
	if value := os.Getenv("CASSANDRA_TEST_PORT"); value != "" {
		port, err := strconv.Atoi(value)
		if err != nil {
			t.Fatalf("CASSANDRA_TEST_PORT: %v", err)
		}
		s.Port = port
	}
	return s
}

// Session is a session on the test database, with keyspace created and tables,
// CREATE TABLE IF NOT EXISTS statements, run. The test is skipped when there is
// no database, and fails when there is one that does not work.
//
// The session is shared by the tests of a process that ask for the same
// keyspace, and the keyspace is kept for the next run. Packages are tested at
// the same time, so give each a keyspace of its own.
func Session(t testing.TB, keyspace string, tables ...string) *gocql.Session {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if session, ok := sessions[keyspace]; ok {
		return session
	}
	if err, ok := failures[keyspace]; ok {
		t.Fatal(err)
	}
	settings := Settings(t, keyspace)
	address := net.JoinHostPort(settings.ContactPoints[0], strconv.Itoa(settings.Port))
	connection, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Skipf("no Cassandra on %s (%v); see package cassandratest for how to start one", address, err)
	}
	connection.Close()
	session, err := connect(settings, tables)
	if err != nil {
		failures[keyspace] = err
		t.Fatal(err)
	}
	sessions[keyspace] = session
	return session
}

func connect(settings cassandra.Settings, tables []string) (*gocql.Session, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cluster, err := cassandra.NewCluster(ctx, settings)
	if err != nil {
		return nil, err
	}
	// Schema changes on a fresh container take a while to settle.
	cluster.Timeout = 30 * time.Second
	cluster.PageSize = PageSize
	session, err := cluster.CreateSession()
	if err != nil {
		return nil, fmt.Errorf("connecting to the test Cassandra: %w", err)
	}
	for _, statement := range append([]string{cassandra.KeyspaceStatement(settings)}, tables...) {
		if err := session.Query(statement).ExecContext(ctx); err != nil {
			session.Close()
			return nil, fmt.Errorf("creating the test schema: %w", err)
		}
	}
	return session, nil
}
