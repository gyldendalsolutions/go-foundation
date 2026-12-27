package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"go.opentelemetry.io/otel/trace"
)

func TestLines(t *testing.T) {
	var out bytes.Buffer
	level := new(slog.LevelVar)
	logger := New(&out, level).With("component", "x")
	logger.Debug("not logged")
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2}}))
	logger.WarnContext(ctx, "traced", "n", 1)
	var line map[string]any
	if err := json.Unmarshal(out.Bytes(), &line); err != nil {
		t.Fatal(err, out.String())
	}
	delete(line, "time")
	want := map[string]any{"level": "WARN", "msg": "traced", "component": "x", "n": 1.0,
		"trace_id": "01000000000000000000000000000000", "span_id": "0200000000000000"}
	if len(line) != len(want) {
		t.Error(line)
	}
	for name, value := range want {
		if line[name] != value {
			t.Errorf("%s is %v, not %v", name, line[name], value)
		}
	}

	out.Reset()
	level.Set(slog.LevelDebug)
	logger.Debug("logged")
	if !bytes.Contains(out.Bytes(), []byte(`"msg":"logged"`)) || bytes.Contains(out.Bytes(), []byte("trace_id")) {
		t.Error(out.String())
	}
}

func TestParseLevel(t *testing.T) {
	for name, want := range map[string]slog.Level{"debug": slog.LevelDebug, " INFO ": slog.LevelInfo, "Warn": slog.LevelWarn,
		"ERROR": slog.LevelError} {
		if got, err := ParseLevel(name); err != nil || got != want {
			t.Errorf("%q: %v %v", name, got, err)
		}
	}
	for _, name := range []string{"", "verbose", "30"} {
		if _, err := ParseLevel(name); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
}
