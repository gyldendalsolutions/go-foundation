package env

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func reader(variables map[string]string) *Reader {
	return New(func(name string) string { return variables[name] })
}

func TestFallbacks(t *testing.T) {
	r := reader(nil)
	if r.String("S", "s") != "s" || !r.Bool("B", true) || r.Int("I", 7, 0) != 7 || r.Port("P", "80") != "80" ||
		r.URL("U") != "" || !reflect.DeepEqual(r.Strings("L", []string{"x"}), []string{"x"}) {
		t.Error("an unset variable is not its fallback")
	}
	if err := r.Err(); err != nil {
		t.Error(err)
	}
}

func TestValues(t *testing.T) {
	r := reader(map[string]string{"S": "a", "B": "False", "I": "12", "P": "8080", "U": "https://example.com/x",
		"L": `["a","b"]`, "E": `[]`})
	if r.String("S", "") != "a" || r.Required("S") != "a" || r.Bool("B", true) || r.Int("I", 0, 0) != 12 ||
		r.Port("P", "") != "8080" || r.URL("U") != "https://example.com/x" {
		t.Error("wrong value")
	}
	if got := r.Strings("L", nil); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Error(got)
	}
	if got := r.Strings("E", []string{"x"}); len(got) != 0 {
		t.Error(got)
	}
	if err := r.Err(); err != nil {
		t.Error(err)
	}
}

func TestMistakes(t *testing.T) {
	for name, read := range map[string]func(*Reader){
		"":                      func(r *Reader) { r.Required("V") },
		"yes":                   func(r *Reader) { r.Bool("V", false) },
		"1.5":                   func(r *Reader) { r.Int("V", 0, 0) },
		"-1":                    func(r *Reader) { r.Int("V", 0, 0) },
		"0":                     func(r *Reader) { r.Port("V", "") },
		"65536":                 func(r *Reader) { r.Port("V", "") },
		"+80":                   func(r *Reader) { r.Port("V", "") },
		"ftp://example.com":     func(r *Reader) { r.URL("V") },
		"example.com":           func(r *Reader) { r.URL("V") },
		"null":                  func(r *Reader) { r.Strings("V", nil) },
		`["hidden-value",""]`:   func(r *Reader) { r.Strings("V", nil) },
		`["hidden-value",null]`: func(r *Reader) { r.Strings("V", nil) },
		`hidden-value`:          func(r *Reader) { r.Strings("V", nil) },
	} {
		r := reader(map[string]string{"V": name})
		read(r)
		err := r.Err()
		if err == nil || !strings.HasPrefix(err.Error(), "V: ") || strings.Contains(err.Error(), "hidden-value") {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestEverythingWrongIsReported(t *testing.T) {
	r := reader(map[string]string{"A": "x"})
	r.Int("A", 0, 0)
	r.Required("B")
	r.Fail("C", errors.New("does not suit A"))
	if got := strings.Count(r.Err().Error(), "\n"); got != 2 {
		t.Error(r.Err())
	}
}
