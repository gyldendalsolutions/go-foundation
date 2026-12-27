// Package env reads a service's settings from environment variables, and
// reports everything that is wrong with them at once, so a misconfigured pod
// stops at startup with the whole list.
//
//	r := env.New(os.Getenv)
//	settings := Settings{
//		Table:  r.Required("TABLE"),
//		Port:   r.Port("PORT", "8000"),
//		Level:  env.Parse(r, "LOG_LEVEL", slog.LevelInfo, logging.ParseLevel),
//	}
//	if err := r.Err(); err != nil {
//		return fmt.Errorf("invalid configuration: %w", err)
//	}
//
// An empty variable is the same as an unset one.
package env

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Reader reads variables and collects what is wrong with them.
type Reader struct {
	getenv func(string) string
	errs   []error
}

// New reads with getenv: os.Getenv outside of tests.
func New(getenv func(string) string) *Reader { return &Reader{getenv: getenv} }

// Err is everything that was wrong, or nil.
func (r *Reader) Err() error { return errors.Join(r.errs...) }

// Fail records a problem with the variable called name, for a check of the
// service's own.
func (r *Reader) Fail(name string, err error) {
	r.errs = append(r.errs, fmt.Errorf("%s: %w", name, err))
}

// Parse reads a variable with parse, or is fallback when it is not set.
func Parse[T any](r *Reader, name string, fallback T, parse func(string) (T, error)) T {
	raw := r.getenv(name)
	if raw == "" {
		return fallback
	}
	value, err := parse(raw)
	if err != nil {
		r.Fail(name, err)
		return fallback
	}
	return value
}

// String is the variable as it is, or fallback when it is not set.
func (r *Reader) String(name, fallback string) string {
	if value := r.getenv(name); value != "" {
		return value
	}
	return fallback
}

// Required is the variable as it is. It must be set.
func (r *Reader) Required(name string) string {
	value := r.getenv(name)
	if value == "" {
		r.Fail(name, errors.New("is not set"))
	}
	return value
}

// Bool is a variable that is true or false (or 1 or 0), in any case.
func (r *Reader) Bool(name string, fallback bool) bool {
	return Parse(r, name, fallback, func(raw string) (bool, error) {
		value, err := strconv.ParseBool(strings.ToLower(strings.TrimSpace(raw)))
		if err != nil {
			return false, fmt.Errorf("%q is not true or false", raw)
		}
		return value, nil
	})
}

// Int is a whole number from lowest up.
func (r *Reader) Int(name string, fallback, lowest int64) int64 {
	return Parse(r, name, fallback, func(raw string) (int64, error) {
		value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("%q is not a whole number", raw)
		}
		if value < lowest {
			return 0, fmt.Errorf("%d is less than %d", value, lowest)
		}
		return value, nil
	})
}

// Port is a TCP port to listen on.
func (r *Reader) Port(name, fallback string) string {
	return Parse(r, name, fallback, func(raw string) (string, error) {
		if port, err := strconv.ParseUint(raw, 10, 16); err != nil || port == 0 {
			return "", fmt.Errorf("%q is not a port", raw)
		}
		return raw, nil
	})
}

// URL is an http or https URL, or "" when it is not set.
func (r *Reader) URL(name string) string {
	return Parse(r, name, "", func(raw string) (string, error) {
		// The value is left out of the error: a URL may hold a password.
		if u, err := url.Parse(raw); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
			return "", errors.New("is not an http or https URL")
		}
		return raw, nil
	})
}

// Strings is a JSON list of strings, such as API_KEYS, or fallback when it is
// not set. An empty string in it is refused: it is a mistake in every list we
// have, and as an API key a dangerous one.
func (r *Reader) Strings(name string, fallback []string) []string {
	return Parse(r, name, fallback, func(raw string) ([]string, error) {
		var items []string
		// The value is left out of the errors: it may be a secret.
		if err := json.Unmarshal([]byte(raw), &items); err != nil || items == nil {
			return nil, errors.New("is not a JSON list of strings")
		}
		for i, item := range items {
			// encoding/json reads a null as an empty string.
			if item == "" {
				return nil, fmt.Errorf("item %d is empty", i)
			}
		}
		return items, nil
	})
}
