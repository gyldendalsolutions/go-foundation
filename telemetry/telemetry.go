// Package telemetry installs the OpenTelemetry SDK, for traces and metrics.
//
// The standard OTEL_* variables configure it, as the Helm charts set them. The
// SDK reads most of them itself: the endpoint, the headers, the sampler and the
// export interval. ConfigFrom reads the rest.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/exporters/stdout/stdoutmetric"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.40.0"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
)

const (
	// How long the last spans and metrics may take to send at shutdown.
	shutdownTimeout = 5 * time.Second
	// The exporters' own default (OTEL_EXPORTER_OTLP_TIMEOUT).
	exportTimeout = 10 * time.Second
	// How long an unused connection to the collector is kept.
	//
	// It must be well below the collector's 60 seconds. The exporters' own
	// client keeps connections for 90, and metrics are sent every 60: just when
	// the collector closes the connection. The upload then fails with EOF or
	// "connection reset by peer", and is not retried.
	idleConnTimeout = 20 * time.Second
)

// Options are what a service decides itself.
type Options struct {
	// ServiceName is the service.name of every span and metric. Dashboards
	// select on it, so it wins over OTEL_SERVICE_NAME.
	ServiceName string
	// ServiceVersion is the service.version, if there is one to tell.
	ServiceVersion string
	Config         Config
	// Logger gets a warning for what goes wrong later, such as a failed export;
	// nil is slog.Default().
	Logger *slog.Logger
	// RuntimeMetrics adds goroutines, memory and garbage collection, as go.*
	// metrics.
	RuntimeMetrics bool
}

// Providers are the installed tracer and meter providers. They do nothing for a
// signal that is turned off.
type Providers struct {
	Tracer trace.TracerProvider
	Meter  metric.MeterProvider

	logger    *slog.Logger
	shutdowns []func(context.Context) error
}

// Setup installs the SDK, also as OpenTelemetry's global providers.
//
//	providers, err := telemetry.Setup(ctx, telemetry.Options{ServiceName: "tagging", Config: settings.Telemetry, Logger: logger})
//	if err != nil {
//		return fmt.Errorf("telemetry: %w", err)
//	}
//	defer providers.Shutdown()
func Setup(ctx context.Context, options Options) (*Providers, error) {
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	logger := options.Logger.With("component", "opentelemetry")
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { logger.Warn("telemetry error", "error", err) }))
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	providers := &Providers{Tracer: tracenoop.NewTracerProvider(), Meter: metricnoop.NewMeterProvider(), logger: logger}
	if options.Config.Disabled {
		return providers, nil
	}

	spans, err := newSpanExporter(ctx, options.Config.Traces)
	if err != nil {
		return nil, fmt.Errorf("traces: %w", err)
	}
	metrics, err := newMetricExporter(ctx, options.Config.Metrics)
	if err != nil {
		return nil, fmt.Errorf("metrics: %w", err)
	}
	res := newResource(ctx, options, logger)
	if spans != nil {
		// The sampler comes from OTEL_TRACES_SAMPLER and OTEL_TRACES_SAMPLER_ARG.
		provider := sdktrace.NewTracerProvider(sdktrace.WithResource(res), sdktrace.WithBatcher(spans))
		otel.SetTracerProvider(provider)
		providers.Tracer = provider
		providers.shutdowns = append(providers.shutdowns, provider.Shutdown)
	}
	if metrics != nil {
		provider := sdkmetric.NewMeterProvider(sdkmetric.WithResource(res),
			sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metrics)))
		otel.SetMeterProvider(provider)
		providers.Meter = provider
		providers.shutdowns = append(providers.shutdowns, provider.Shutdown)
		if options.RuntimeMetrics {
			if err := runtime.Start(runtime.WithMeterProvider(provider)); err != nil {
				providers.Shutdown()
				return nil, fmt.Errorf("runtime metrics: %w", err)
			}
		}
	}
	return providers, nil
}

// Shutdown sends what has not been sent yet, for at most five seconds, and
// stops the SDK. It has no context to pass: by the time it is called, the
// service's own is done.
func (p *Providers) Shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	var errs []error
	for _, shutdown := range p.shutdowns {
		errs = append(errs, shutdown(ctx))
	}
	if err := errors.Join(errs...); err != nil {
		p.logger.Warn("telemetry shutdown failed", "error", err)
	}
}

// newSpanExporter is nil when traces are turned off.
func newSpanExporter(ctx context.Context, exporter Exporter) (sdktrace.SpanExporter, error) {
	switch exporter {
	case OTLP, "":
		var options []otlptracehttp.Option
		if !customised("TRACES") {
			options = append(options, otlptracehttp.WithHTTPClient(newHTTPClient(idleConnTimeout)))
		}
		return otlptracehttp.New(ctx, options...)
	case Console:
		return stdouttrace.New()
	case None:
		return nil, nil
	}
	return nil, fmt.Errorf("unsupported exporter %q", exporter)
}

// newMetricExporter is nil when metrics are turned off.
func newMetricExporter(ctx context.Context, exporter Exporter) (sdkmetric.Exporter, error) {
	switch exporter {
	case OTLP, "":
		var options []otlpmetrichttp.Option
		if !customised("METRICS") {
			options = append(options, otlpmetrichttp.WithHTTPClient(newHTTPClient(idleConnTimeout)))
		}
		return otlpmetrichttp.New(ctx, options...)
	case Console:
		return stdoutmetric.New()
	case None:
		return nil, nil
	}
	return nil, fmt.Errorf("unsupported exporter %q", exporter)
}

// newHTTPClient is the client the exporters make for themselves, but for how
// long it keeps idle connections. It is not http.DefaultTransport's clone, since
// a service may have instrumented that one, and would then trace its exports.
func newHTTPClient(idle time.Duration) *http.Client {
	return &http.Client{
		Timeout: exportTimeout,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       idle,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
		},
	}
}

// newResource describes the service, with OTEL_RESOURCE_ATTRIBUTES. A malformed
// attribute is logged and left out: a mistake there must not stop the service.
func newResource(ctx context.Context, options Options, logger *slog.Logger) *resource.Resource {
	attributes := resource.WithAttributes(semconv.ServiceName(options.ServiceName))
	if options.ServiceVersion != "" {
		attributes = resource.WithAttributes(semconv.ServiceName(options.ServiceName),
			semconv.ServiceVersion(options.ServiceVersion))
	}
	res, err := resource.New(ctx, resource.WithFromEnv(), resource.WithTelemetrySDK(), attributes)
	if err != nil {
		// res still holds everything that could be read.
		logger.Warn("telemetry resource", "error", err)
	}
	return res
}
