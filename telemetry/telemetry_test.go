package telemetry

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/gyldendalsolutions/go-foundation/env"
)

// collector stands in for the OpenTelemetry collector, and keeps what it gets.
type collector struct {
	*httptest.Server
	mu     sync.Mutex
	bodies map[string]string
}

func newCollector(t *testing.T) *collector {
	c := &collector{bodies: map[string]string{}}
	c.Server = httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.bodies[r.URL.Path] += string(body)
	}))
	t.Cleanup(c.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", c.URL)
	return c
}

func (c *collector) got(path string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bodies[path]
}

func use(t *testing.T, p *Providers) {
	t.Helper()
	_, span := p.Tracer.Tracer("test").Start(t.Context(), "a-span")
	span.End()
	counter, err := p.Meter.Meter("test").Int64Counter("a_counter")
	if err != nil {
		t.Fatal(err)
	}
	counter.Add(t.Context(), 1)
	p.Shutdown()
}

func TestBothSignalsAreExported(t *testing.T) {
	c := newCollector(t)
	t.Setenv("OTEL_SERVICE_NAME", "from-the-environment")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment.name=staging")
	p, err := Setup(t.Context(), Options{ServiceName: "the-service", ServiceVersion: "1.2.3", RuntimeMetrics: true,
		Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	use(t, p)
	// The names are readable in the protobuf.
	for path, wanted := range map[string][]string{
		"/v1/traces":  {"a-span", "the-service", "1.2.3", "staging"},
		"/v1/metrics": {"a_counter", "the-service", "1.2.3", "staging", "go.goroutine.count"},
	} {
		for _, want := range wanted {
			if !strings.Contains(c.got(path), want) {
				t.Errorf("%s has no %s", path, want)
			}
		}
		if strings.Contains(c.got(path), "from-the-environment") {
			t.Errorf("%s: OTEL_SERVICE_NAME won", path)
		}
	}
}

func TestASignalCanBeTurnedOff(t *testing.T) {
	for _, tc := range []struct {
		config          Config
		traces, metrics bool
	}{
		{Config{Traces: None}, false, true},
		{Config{Metrics: None}, true, false},
		{Config{Disabled: true}, false, false},
	} {
		c := newCollector(t)
		p, err := Setup(t.Context(), Options{ServiceName: "s", Config: tc.config, Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		use(t, p)
		if (c.got("/v1/traces") != "") != tc.traces || (c.got("/v1/metrics") != "") != tc.metrics {
			t.Errorf("%+v: traces %d bytes, metrics %d bytes", tc.config, len(c.got("/v1/traces")), len(c.got("/v1/metrics")))
		}
	}
}

func TestMistakesInTheEnvironmentDoNotStopTheService(t *testing.T) {
	newCollector(t)
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "malformed")
	var log bytes.Buffer
	p, err := Setup(t.Context(), Options{ServiceName: "s", Logger: slog.New(slog.NewJSONHandler(&log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	p.Shutdown()
	otel.Handle(io.ErrUnexpectedEOF)
	for _, want := range []string{"telemetry resource", "telemetry error", io.ErrUnexpectedEOF.Error()} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("%q is not in the log: %s", want, log.String())
		}
	}
}

// A collector that closes a connection just as it is used again loses the
// upload, which is what a too long idle timeout leads to.
func TestIdleConnectionsAreNotReused(t *testing.T) {
	if idleConnTimeout >= time.Minute {
		t.Error("the collector closes idle connections after a minute")
	}
	var mu sync.Mutex
	seen := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if seen[r.RemoteAddr] {
			panic(http.ErrAbortHandler) // Closes the connection without an answer.
		}
		seen[r.RemoteAddr] = true
	}))
	t.Cleanup(server.Close)
	export := func(client *http.Client) error {
		exporter, err := otlpmetrichttp.New(t.Context(), otlpmetrichttp.WithEndpointURL(server.URL),
			otlpmetrichttp.WithHTTPClient(client))
		if err != nil {
			t.Fatal(err)
		}
		if err := exporter.Export(t.Context(), &metricdata.ResourceMetrics{}); err != nil {
			t.Fatal("the first upload failed:", err)
		}
		time.Sleep(200 * time.Millisecond)
		return exporter.Export(t.Context(), &metricdata.ResourceMetrics{})
	}
	if err := export(newHTTPClient(time.Minute)); err == nil {
		t.Error("the connection was not reused, so this test shows nothing")
	}
	if err := export(newHTTPClient(20 * time.Millisecond)); err != nil {
		t.Error("an idle connection was reused:", err)
	}
}

func TestConfigFrom(t *testing.T) {
	read := func(variables map[string]string) (Config, error) {
		r := env.New(func(name string) string { return variables[name] })
		return ConfigFrom(r), r.Err()
	}
	for _, tc := range []struct {
		variables map[string]string
		want      Config
	}{
		{nil, Config{Traces: OTLP, Metrics: OTLP}},
		{map[string]string{"OTEL_SDK_DISABLED": "TRUE"}, Config{Disabled: true, Traces: OTLP, Metrics: OTLP}},
		{map[string]string{"OTEL_SDK_DISABLED": "1"}, Config{Traces: OTLP, Metrics: OTLP}},
		{map[string]string{"OTEL_TRACES_EXPORTER": "Console", "OTEL_METRICS_EXPORTER": "none"}, Config{Traces: Console, Metrics: None}},
	} {
		if got, err := read(tc.variables); err != nil || got != tc.want {
			t.Errorf("%v: %+v, %v", tc.variables, got, err)
		}
	}
	_, err := read(map[string]string{"OTEL_TRACES_EXPORTER": "zipkin", "OTEL_METRICS_EXPORTER": "otlp,console"})
	if err == nil || !strings.Contains(err.Error(), "OTEL_TRACES_EXPORTER") || !strings.Contains(err.Error(), "OTEL_METRICS_EXPORTER") {
		t.Error(err)
	}
	if _, err := Setup(context.Background(), Options{Config: Config{Traces: "zipkin"}}); err == nil {
		t.Error("Setup accepted an unknown exporter")
	}
}

// These settings only work with the exporters' own client.
func TestCustomised(t *testing.T) {
	if customised("TRACES") {
		t.Error("customised by nothing")
	}
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_TIMEOUT", "5000")
	if customised("TRACES") || !customised("METRICS") {
		t.Error("OTEL_EXPORTER_OTLP_METRICS_TIMEOUT is for metrics only")
	}
	t.Setenv("OTEL_EXPORTER_OTLP_CERTIFICATE", "/ca.pem")
	if !customised("TRACES") {
		t.Error("OTEL_EXPORTER_OTLP_CERTIFICATE is for both")
	}
}
