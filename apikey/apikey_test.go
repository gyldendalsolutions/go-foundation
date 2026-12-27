package apikey

import "testing"

func TestValid(t *testing.T) {
	keys := New([]string{"first", "second", ""})
	for key, want := range map[string]bool{"first": true, "second": true, "": false, "firs": false, "first ": false, "FIRST": false} {
		if keys.Valid(key) != want {
			t.Errorf("%q", key)
		}
	}
	if keys.Empty() || !New([]string{""}).Empty() {
		t.Error("Empty")
	}
	if (Keys{}).Valid("") || New(nil).Valid("x") || New([]string{""}).Valid("") {
		t.Error("accepted without keys")
	}
	// The same key twice is still one key.
	if !New([]string{"a", "a"}).Valid("a") {
		t.Error("refused a key listed twice")
	}
}
