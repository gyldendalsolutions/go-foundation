// Package userdeletion reads the messages that ask services to delete what a
// deleted user has stored. Every service gets them on a queue of its own:
//
//	{"event": "delete", "myAccountID": "SYSTIMEMYACCOUNT", "ekeysUserid": "123"}
package userdeletion

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/gyldendalsolutions/go-foundation/sqsworker"
)

// User is the user to delete. A user id is only unique within its MyAccount.
type User struct {
	ID          string
	MyAccountID string
}

// Handler handles the messages for a sqsworker.Worker with remove, which must
// not mind a user that has nothing stored, or not any more. A message that is
// not understood is discarded.
func Handler(remove func(context.Context, User) error) sqsworker.Handler {
	return func(ctx context.Context, message types.Message) error {
		user, err := Parse(aws.ToString(message.Body))
		if err != nil {
			return sqsworker.Discard(err)
		}
		return remove(ctx, user)
	}
}

// Parse reads the body of a message.
func Parse(body string) (User, error) {
	var members map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &members) != nil || members == nil {
		return User{}, errors.New("not a JSON object")
	}
	if text(members["event"]) != "delete" {
		return User{}, errors.New("the event is not delete")
	}
	user := User{ID: text(members["ekeysUserid"]), MyAccountID: text(members["myAccountID"])}
	if user.ID == "" || user.MyAccountID == "" {
		return User{}, errors.New("ekeysUserid and myAccountID are required")
	}
	return user, nil
}

// text is a JSON string, or a number as it is written, since ids may be sent as
// either; "" for anything else.
func text(raw json.RawMessage) string {
	var value string
	if json.Unmarshal(raw, &value) == nil {
		return value
	}
	var number json.Number
	if json.Unmarshal(raw, &number) == nil {
		return number.String()
	}
	return ""
}
