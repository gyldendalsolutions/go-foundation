// Package logging sets up a service's logs: one JSON object a line, from
// log/slog's JSON handler, with the trace and span a line is logged in:
//
//	{"time":"2026-12-23T10:15:02.123456Z","level":"ERROR","msg":"embedding failed",
//	 "error":"...","trace_id":"...","span_id":"..."}
package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"go.opentelemetry.io/otel/trace"
)

// New is a logger writing JSON lines to w at level and above. Give it a
// *slog.LevelVar to log before the configuration, which has the level, is read.
func New(w io.Writer, level slog.Leveler) *slog.Logger {
	return slog.New(traceHandler{slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})})
}

// ParseLevel reads a level name: DEBUG, INFO, WARN or ERROR, in any case.
func ParseLevel(name string) (slog.Level, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(strings.TrimSpace(name))); err != nil {
		return 0, fmt.Errorf("unknown log level %q: use DEBUG, INFO, WARN or ERROR", name)
	}
	return level, nil
}

// traceHandler adds trace_id and span_id to a record logged with the context
// of a span, so the line can be found from the trace and back.
type traceHandler struct{ slog.Handler }

func (h traceHandler) Handle(ctx context.Context, record slog.Record) error {
	if span := trace.SpanContextFromContext(ctx); span.IsValid() {
		// A record may be shared with other handlers.
		record = record.Clone()
		record.AddAttrs(slog.String("trace_id", span.TraceID().String()), slog.String("span_id", span.SpanID().String()))
	}
	return h.Handler.Handle(ctx, record)
}

func (h traceHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceHandler{h.Handler.WithAttrs(attrs)}
}

func (h traceHandler) WithGroup(name string) slog.Handler {
	return traceHandler{h.Handler.WithGroup(name)}
}
