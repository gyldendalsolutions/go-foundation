package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var discard = slog.New(slog.DiscardHandler)

// serve runs Serve in the background, and returns its URL and result.
func serve(t *testing.T, ctx context.Context, handler http.HandlerFunc, options Options) (string, chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	options.Listener, options.Logger = listener, discard
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, &http.Server{Handler: handler}, options) }()
	return "http://" + listener.Addr().String(), done
}

func TestServeFinishesTheRequestsInHand(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	started, finish := make(chan bool), make(chan bool)
	url, done := serve(t, ctx, func(w http.ResponseWriter, r *http.Request) {
		started <- true
		<-finish
		if r.Context().Err() == nil {
			_, _ = io.WriteString(w, "finished")
		}
	}, Options{})
	answer := make(chan string, 1)
	go func() {
		response, err := http.Get(url)
		if err != nil {
			answer <- err.Error()
			return
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		answer <- string(body)
	}()
	<-started
	stop()
	// Shutdown closes the listener first.
	for {
		connection, err := net.Dial("tcp", strings.TrimPrefix(url, "http://"))
		if err != nil {
			break
		}
		connection.Close()
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case err := <-done:
		t.Fatal("stopped with a request in hand:", err)
	default:
	}
	close(finish)
	if got := <-answer; got != "finished" {
		t.Error(got)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestServeGoesOnWhileDraining(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	url, done := serve(t, ctx, func(http.ResponseWriter, *http.Request) {}, Options{Drain: 300 * time.Millisecond})
	stop()
	time.Sleep(50 * time.Millisecond)
	response, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestServeGivesUpOnASlowRequest(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	started := make(chan bool)
	url, done := serve(t, ctx, func(_ http.ResponseWriter, r *http.Request) {
		started <- true
		<-r.Context().Done()
	}, Options{ShutdownTimeout: 50 * time.Millisecond})
	go func() {
		if response, err := http.Get(url); err == nil {
			response.Body.Close()
		}
	}()
	<-started
	stop()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "still running") {
		t.Error(err)
	}
}

func TestServeCannotListen(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := Serve(t.Context(), &http.Server{Addr: listener.Addr().String()}, Options{Logger: discard}); err == nil {
		t.Error("no error for a port in use")
	}
}

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	if err := Healthcheck(t.Context(), server.URL); err != nil {
		t.Error(err)
	}
	status = http.StatusServiceUnavailable
	if err := Healthcheck(t.Context(), server.URL); err == nil {
		t.Error("a 503 is healthy")
	}
	server.Close()
	if err := Healthcheck(t.Context(), server.URL); err == nil {
		t.Error("no answer is healthy")
	}
}

// logged is the lines the access log has for one request to handler.
func logged(t *testing.T, handler http.Handler, r *http.Request, options AccessLogOptions) ([]map[string]any, *httptest.ResponseRecorder) {
	t.Helper()
	var out bytes.Buffer
	options.Logger = slog.New(slog.NewJSONHandler(&out, nil))
	w := httptest.NewRecorder()
	AccessLog(handler, options).ServeHTTP(w, r)
	var lines []map[string]any
	for decoder := json.NewDecoder(&out); decoder.More(); {
		var line map[string]any
		if err := decoder.Decode(&line); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	return lines, w
}

func TestAccessLog(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/users/7?secret=x", nil)
	r.Header.Set("User-Agent", "test/1")
	r.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.1")
	mux := http.NewServeMux()
	mux.HandleFunc("POST /users/{id}", func(w http.ResponseWriter, r *http.Request) {
		LogAttrs(r.Context(), slog.String("auth_method", "jwt"))
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "hello")
	})
	lines, _ := logged(t, mux, r, AccessLogOptions{})
	if len(lines) != 1 {
		t.Fatal(lines)
	}
	line := lines[0]
	if duration, ok := line["duration_ms"].(float64); !ok || duration < 0 || duration > 5000 {
		t.Error(line["duration_ms"])
	}
	delete(line, "duration_ms")
	delete(line, "time")
	want := map[string]any{"level": "INFO", "msg": "request", "method": "POST", "path": "/users/7", "status": 201.0,
		"bytes": 5.0, "client_addr": "198.51.100.7", "user_agent": "test/1", "auth_method": "jwt"}
	for name, value := range want {
		if line[name] != value {
			t.Errorf("%s is %v, not %v", name, line[name], value)
		}
	}
	if len(line) != len(want) {
		t.Error(line)
	}
	// What is around the log needs the route.
	if r.Pattern != "POST /users/{id}" {
		t.Errorf("pattern %q", r.Pattern)
	}
	LogAttrs(t.Context(), slog.Int("ignored", 1))
}

// httptest.ResponseRecorder takes an early 1xx for the answer, so this needs a
// real server.
func TestInformationalResponses(t *testing.T) {
	var out bytes.Buffer
	server := httptest.NewServer(AccessLog(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "hello")
	}), AccessLogOptions{Logger: slog.New(slog.NewJSONHandler(&out, nil))}))
	response, err := http.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	server.Close() // Waits for the handler, and so for its line.
	if response.StatusCode != 201 || !strings.Contains(out.String(), `"status":201,"bytes":5,`) {
		t.Error(response.StatusCode, out.String())
	}
}

func TestAccessLogOfUnusualRequests(t *testing.T) {
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	nothing := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if lines, _ := logged(t, nothing, httptest.NewRequest(http.MethodGet, "/", nil), AccessLogOptions{}); lines[0]["status"] != 200.0 {
		t.Error(lines)
	}
	if lines, _ := logged(t, nothing, httptest.NewRequest(http.MethodGet, "/", nil).WithContext(gone), AccessLogOptions{}); lines[0]["status"] != 499.0 {
		t.Error(lines)
	}
	skip := AccessLogOptions{Skip: func(r *http.Request) bool { return r.URL.Path == "/healthz" }}
	if lines, _ := logged(t, nothing, httptest.NewRequest(http.MethodGet, "/healthz", nil), skip); len(lines) != 0 {
		t.Error(lines)
	}
}

func TestPanics(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	early := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("oh no") })
	lines, w := logged(t, early, r, AccessLogOptions{})
	if len(lines) != 2 || lines[0]["panic"] != "oh no" || lines[0]["level"] != "ERROR" || lines[1]["status"] != 500.0 ||
		w.Code != 500 || strings.Contains(w.Body.String(), "oh no") {
		t.Error(lines, w.Code, w.Body)
	}
	if stack, _ := lines[0]["stack"].(string); !strings.Contains(stack, "TestPanics") {
		t.Error("the stack does not show where it panicked:", stack)
	}
	_, w = logged(t, early, r, AccessLogOptions{InternalError: func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"detail":"internal error"}`)
	}})
	if w.Body.String() != `{"detail":"internal error"}` {
		t.Error(w.Body)
	}
	late := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "begun")
		panic("oh no")
	})
	lines, w = logged(t, late, r, AccessLogOptions{})
	if w.Code != 200 || w.Body.String() != "begun" || lines[1]["status"] != 200.0 {
		t.Error(lines, w.Code, w.Body)
	}
	defer func() {
		if recover() != http.ErrAbortHandler {
			t.Error("http.ErrAbortHandler was not passed on")
		}
	}()
	logged(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }), r, AccessLogOptions{})
}

func TestFlushing(t *testing.T) {
	_, w := logged(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
		}
	}), httptest.NewRequest(http.MethodGet, "/", nil), AccessLogOptions{})
	if !w.Flushed {
		t.Error("not flushed")
	}
}

func TestClientAddr(t *testing.T) {
	for _, tc := range []struct {
		remote    string
		forwarded []string
		want      string
	}{
		{"192.0.2.1:1234", nil, "192.0.2.1"},
		{"[2001:db8::1]:1234", nil, "2001:db8::1"},
		{"[::ffff:192.0.2.1]:1234", nil, "192.0.2.1"},
		{"10.0.0.1:1", []string{"198.51.100.7"}, "198.51.100.7"},
		{"10.0.0.1:1", []string{"198.51.100.7:5000"}, "198.51.100.7"},
		{"10.0.0.1:1", []string{"198.51.100.7, 10.1.2.3, 100.64.0.9"}, "198.51.100.7"},
		// The client claims to be someone else.
		{"10.0.0.1:1", []string{"203.0.113.9, 198.51.100.7"}, "198.51.100.7"},
		{"10.0.0.1:1", []string{"203.0.113.9", "198.51.100.7"}, "198.51.100.7"},
		{"10.0.0.1:1", []string{"10.9.9.9"}, "10.0.0.1"},
		{"10.0.0.1:1", []string{"unknown, , 127.0.0.1"}, "10.0.0.1"},
		{"@", nil, ""},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = tc.remote
		r.Header["X-Forwarded-For"] = tc.forwarded
		if got := clientAddrText(r); got != tc.want {
			t.Errorf("%s %q: %q", tc.remote, tc.forwarded, got)
		}
	}
}
