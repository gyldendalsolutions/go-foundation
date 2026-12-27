package userdeletion

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/gyldendalsolutions/go-foundation/sqsworker"
)

func TestParse(t *testing.T) {
	for body, want := range map[string]User{
		`{"event":"delete","myAccountID":"A","ekeysUserid":"12"}`:                 {"12", "A"},
		`{"event":"delete","myAccountID":"A","ekeysUserid":12,"extra":{}}`:        {"12", "A"},
		`{"event":"delete","myAccountID":"A","ekeysUserid":12345678901234567890}`: {"12345678901234567890", "A"},
	} {
		if got, err := Parse(body); err != nil || got != want {
			t.Errorf("%s: %+v %v", body, got, err)
		}
	}
	for _, body := range []string{"", "x", "null", "[]", `{}`,
		`{"event":"update","myAccountID":"A","ekeysUserid":"12"}`,
		`{"myAccountID":"A","ekeysUserid":"12"}`,
		`{"event":"delete","myAccountID":"A"}`,
		`{"event":"delete","myAccountID":"A","ekeysUserid":null}`,
		`{"event":"delete","myAccountID":"","ekeysUserid":"12"}`,
		`{"event":"delete","myAccountID":["A"],"ekeysUserid":"12"}`,
	} {
		if user, err := Parse(body); err == nil {
			t.Errorf("%s: %+v", body, user)
		}
	}
}

func TestHandler(t *testing.T) {
	down := errors.New("the database is down")
	var removed []User
	handler := Handler(func(_ context.Context, user User) error {
		removed = append(removed, user)
		return down
	})
	handle := func(body string) error { return handler(t.Context(), types.Message{Body: aws.String(body)}) }
	// Compared with ==: not wrapped by Discard, so it is tried again.
	if err := handle(`{"event":"delete","myAccountID":"A","ekeysUserid":"12"}`); err != down {
		t.Error(err)
	}
	discarded := sqsworker.Discard(nil)
	if err := handle("x"); err == nil || !sameType(err, discarded) {
		t.Errorf("%T", err)
	}
	if err := handler(t.Context(), types.Message{}); !sameType(err, discarded) {
		t.Errorf("%T", err)
	}
	if len(removed) != 1 || removed[0] != (User{"12", "A"}) {
		t.Error(removed)
	}
}

func sameType(a, b error) bool { return reflect.TypeOf(a) == reflect.TypeOf(b) }
