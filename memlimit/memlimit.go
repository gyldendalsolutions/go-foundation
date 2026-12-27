// Package memlimit holds the Go runtime to the container's memory limit, so
// that it collects garbage harder when memory runs short instead of being
// killed.
package memlimit

import (
	"fmt"
	"log/slog"
	"runtime/debug"
	"strconv"
)

// Variable is where the Helm charts pass the container's memory limit from the
// pod spec (resourceFieldRef limits.memory).
const Variable = "MEMORY_LIMIT_BYTES"

// The share of the container's memory the Go runtime may use, leaving room for
// what it does not count.
const sharePercent = 80

// Set gives the Go runtime a soft limit of 80% of MEMORY_LIMIT_BYTES. It does
// nothing when that is not set or 0, or when GOMEMLIMIT, which the runtime
// reads itself, is set.
func Set(getenv func(string) string, logger *slog.Logger) error {
	raw := getenv(Variable)
	if raw == "" {
		return nil
	}
	container, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || container < 0 {
		return fmt.Errorf("%s: %q is not a number of bytes", Variable, raw)
	}
	if container == 0 || getenv("GOMEMLIMIT") != "" {
		return nil
	}
	limit := container / 100 * sharePercent
	debug.SetMemoryLimit(limit)
	logger.Info("Go memory limit set", "limit_mib", limit>>20, "container_mib", container>>20)
	return nil
}
