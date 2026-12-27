package httpserver

import (
	"context"
	"log/slog"
	"net/http"
	"runtime/debug"
	"sync"
	"time"
)

// statusClientClosedRequest is nginx's status for a client that did not wait
// for the answer. It is only logged.
const statusClientClosedRequest = 499

// AccessLogOptions may all be left out.
type AccessLogOptions struct {
	// Logger gets the lines; nil is slog.Default().
	Logger *slog.Logger
	// Skip is whether to leave a request out of the log, such as the probes
	// that Kubernetes sends every few seconds. A panic is always logged.
	Skip func(*http.Request) bool
	// InternalError answers a request whose handler panicked, with a 500 in the
	// API's own format; nil answers in plain text.
	InternalError func(http.ResponseWriter, *http.Request)
}

// AccessLog logs a line for each request once it has been answered:
//
//	{"time":"...","level":"INFO","msg":"request","method":"GET","path":"/v1/users","status":200,"bytes":512,
//	 "duration_ms":3.2,"client_addr":"192.0.2.1","user_agent":"..."}
//
// It also turns a panic in a handler into a 500, and logs it. Put it inside
// OpenTelemetry's handler, so that the lines have the request's trace_id.
func AccessLog(next http.Handler, options AccessLogOptions) http.Handler {
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	internalError := options.InternalError
	if internalError == nil {
		internalError = func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		recorder := &responseRecorder{ResponseWriter: w}
		extra := &attributes{}
		inner := r.WithContext(context.WithValue(r.Context(), attributesKey{}, extra))
		defer func() {
			// http.ServeMux sets the route on the request it gets, and what is
			// around this, such as OpenTelemetry's handler, reads it from its own.
			r.Pattern = inner.Pattern
			if recovered := recover(); recovered != nil {
				if recovered == http.ErrAbortHandler {
					panic(recovered)
				}
				logger.ErrorContext(r.Context(), "request panicked", "method", r.Method, "path", r.URL.Path,
					"panic", recovered, "stack", string(debug.Stack()))
				// An answer that was begun keeps the status the client got.
				if recorder.status == 0 {
					internalError(recorder, inner)
				}
			}
			if options.Skip != nil && options.Skip(r) {
				return
			}
			status := recorder.status
			if status == 0 {
				status = http.StatusOK
				if r.Context().Err() != nil {
					status = statusClientClosedRequest
				}
			}
			line := []slog.Attr{
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.Int("status", status),
				slog.Int64("bytes", recorder.bytes),
				slog.Float64("duration_ms", float64(time.Since(start).Microseconds())/1000),
				slog.String("client_addr", clientAddrText(r)),
				slog.String("user_agent", r.UserAgent()),
			}
			logger.LogAttrs(r.Context(), slog.LevelInfo, "request", append(line, extra.all()...)...)
		}()
		next.ServeHTTP(recorder, inner)
	})
}

type attributesKey struct{}

type attributes struct {
	mu   sync.Mutex
	list []slog.Attr
}

func (a *attributes) all() []slog.Attr {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.list
}

// LogAttrs adds to the request's line in the access log, such as how it was
// authenticated. ctx is the request's; without AccessLog it does nothing.
func LogAttrs(ctx context.Context, attrs ...slog.Attr) {
	if extra, ok := ctx.Value(attributesKey{}).(*attributes); ok {
		extra.mu.Lock()
		defer extra.mu.Unlock()
		extra.list = append(extra.list, attrs...)
	}
}

// responseRecorder remembers the status and size of a response.
type responseRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *responseRecorder) WriteHeader(status int) {
	// 1xx is followed by the real one, except for 101, a protocol switch.
	if w.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseRecorder) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(data)
	w.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController flush and set deadlines.
func (w *responseRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }
