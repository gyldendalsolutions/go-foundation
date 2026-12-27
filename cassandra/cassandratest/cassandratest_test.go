package cassandratest

import "testing"

func TestSession(t *testing.T) {
	const table = "CREATE TABLE IF NOT EXISTS go_foundation_test.rows (id text, n int, PRIMARY KEY (id, n))"
	session := Session(t, "go_foundation_test", table)
	if again := Session(t, "go_foundation_test", table); again != session {
		t.Error("the session is not shared")
	}
	for n := range 2*PageSize + 1 {
		if err := session.Query("INSERT INTO go_foundation_test.rows (id, n) VALUES (?, ?)", "a", n).ExecContext(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	rows := session.Query("SELECT n FROM go_foundation_test.rows WHERE id = ?", "a").IterContext(t.Context())
	var n, count int
	for rows.Scan(&n) {
		if n != count {
			t.Errorf("row %d is %d", count, n)
		}
		count++
	}
	if err := rows.Close(); err != nil || count != 2*PageSize+1 {
		t.Errorf("%d rows, %v", count, err)
	}
	// A lightweight transaction, on a row that is there.
	applied, err := session.Query("INSERT INTO go_foundation_test.rows (id, n) VALUES (?, ?) IF NOT EXISTS", "a", 0).
		MapScanCASContext(t.Context(), map[string]any{})
	if err != nil || applied {
		t.Errorf("applied %v, %v", applied, err)
	}
}
