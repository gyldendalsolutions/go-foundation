package memlimit

import (
	"log/slog"
	"runtime/debug"
	"testing"
)

func TestSet(t *testing.T) {
	before := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(before) })
	for _, tc := range []struct {
		container, gomemlimit string
		want                  int64
		fails                 bool
	}{
		{"1000000000", "", 800_000_000, false},
		{"1000000000", "500MiB", before, false},
		{"", "", before, false},
		{"0", "", before, false},
		{"-1", "", before, true},
		{"512Mi", "", before, true},
	} {
		debug.SetMemoryLimit(before)
		variables := map[string]string{Variable: tc.container, "GOMEMLIMIT": tc.gomemlimit}
		err := Set(func(name string) string { return variables[name] }, slog.New(slog.DiscardHandler))
		if got := debug.SetMemoryLimit(-1); got != tc.want || (err != nil) != tc.fails {
			t.Errorf("%+v: limit %d, error %v", tc, got, err)
		}
	}
}
