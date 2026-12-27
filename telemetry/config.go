package telemetry

import (
	"fmt"
	"os"
	"strings"

	"github.com/gyldendalsolutions/go-foundation/env"
)

// Exporter is where a signal is sent.
type Exporter string

// The exporters OTEL_TRACES_EXPORTER and OTEL_METRICS_EXPORTER may name. The
// standard's other exporters, and its lists of several, are refused.
const (
	OTLP    Exporter = "otlp"
	Console Exporter = "console"
	None    Exporter = "none"
)

// Config is what the SDK does not read from the environment by itself. The zero
// value exports both signals over OTLP.
type Config struct {
	// OTEL_SDK_DISABLED=true turns telemetry off.
	Disabled bool
	// OTEL_TRACES_EXPORTER and OTEL_METRICS_EXPORTER; OTLP when empty.
	Traces, Metrics Exporter
}

// ConfigFrom reads the configuration. There is no log exporter: services log to
// stdout, and OTEL_LOGS_EXPORTER is not read.
func ConfigFrom(r *env.Reader) Config {
	return Config{
		// Only "true" disables the SDK, by its specification.
		Disabled: strings.EqualFold(strings.TrimSpace(r.String("OTEL_SDK_DISABLED", "")), "true"),
		Traces:   env.Parse(r, "OTEL_TRACES_EXPORTER", OTLP, parseExporter),
		Metrics:  env.Parse(r, "OTEL_METRICS_EXPORTER", OTLP, parseExporter),
	}
}

func parseExporter(value string) (Exporter, error) {
	switch exporter := Exporter(strings.ToLower(strings.TrimSpace(value))); exporter {
	case OTLP, Console, None:
		return exporter, nil
	}
	return "", fmt.Errorf("unsupported exporter %q: use otlp, console or none", value)
}

// customised is whether the environment has a setting for signal (TRACES or
// METRICS) that the OTLP exporters apply only to an HTTP client of their own.
func customised(signal string) bool {
	for _, setting := range []string{"TIMEOUT", "CERTIFICATE", "CLIENT_CERTIFICATE", "CLIENT_KEY"} {
		if os.Getenv("OTEL_EXPORTER_OTLP_"+setting) != "" || os.Getenv("OTEL_EXPORTER_OTLP_"+signal+"_"+setting) != "" {
			return true
		}
	}
	return false
}
