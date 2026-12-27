package sqsworker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

// queue answers each receive with the next batch, and stops the worker when
// there are no more.
type queue struct {
	batches  [][]string
	failures int
	stop     context.CancelFunc

	received []*sqs.ReceiveMessageInput
	deleted  []string
}

func (q *queue) ReceiveMessage(ctx context.Context, input *sqs.ReceiveMessageInput, _ ...func(*sqs.Options)) (*sqs.ReceiveMessageOutput, error) {
	q.received = append(q.received, input)
	if q.failures > 0 {
		q.failures--
		return nil, errors.New("SQS is down")
	}
	if len(q.batches) == 0 {
		q.stop()
		return nil, ctx.Err()
	}
	var output sqs.ReceiveMessageOutput
	for _, body := range q.batches[0] {
		output.Messages = append(output.Messages, types.Message{Body: aws.String(body), ReceiptHandle: aws.String("receipt " + body)})
	}
	q.batches = q.batches[1:]
	return &output, nil
}

func (q *queue) DeleteMessage(ctx context.Context, input *sqs.DeleteMessageInput, _ ...func(*sqs.Options)) (*sqs.DeleteMessageOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	q.deleted = append(q.deleted, *input.ReceiptHandle)
	return &sqs.DeleteMessageOutput{}, nil
}

func run(t *testing.T, q *queue, w Worker) {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	q.stop = stop
	w.Client, w.QueueURL, w.Logger = q, "https://queue.example/q", slog.New(slog.DiscardHandler)
	w.Run(ctx)
}

func TestWhatIsTakenOffTheQueue(t *testing.T) {
	q := &queue{batches: [][]string{{"good", "failing"}, {"useless"}, {}, {"slow"}}}
	var handled []string
	run(t, q, Worker{MessageTimeout: 20 * time.Millisecond, BatchSize: 10, AttributeNames: []string{"All"},
		Handle: func(ctx context.Context, message types.Message) error {
			handled = append(handled, *message.Body)
			switch *message.Body {
			case "failing":
				return errors.New("the database is down")
			case "useless":
				return fmt.Errorf("parsing: %w", Discard(errors.New("not JSON")))
			case "slow":
				<-ctx.Done() // Finishes, but used all of its time.
			}
			return nil
		}})
	if want := []string{"good", "failing", "useless", "slow"}; !reflect.DeepEqual(handled, want) {
		t.Error("handled", handled)
	}
	if want := []string{"receipt good", "receipt useless", "receipt slow"}; !reflect.DeepEqual(q.deleted, want) {
		t.Error("deleted", q.deleted)
	}
	if first := q.received[0]; first.MaxNumberOfMessages != 10 || first.WaitTimeSeconds != 20 || *first.QueueUrl != "https://queue.example/q" ||
		!reflect.DeepEqual(first.MessageAttributeNames, []string{"All"}) {
		t.Errorf("%+v", first)
	}
}

func TestItGoesOnAfterFailedReceives(t *testing.T) {
	q := &queue{failures: 3, batches: [][]string{{"a"}}}
	start := time.Now()
	run(t, q, Worker{Backoff: 10 * time.Millisecond, Handle: func(context.Context, types.Message) error { return nil }})
	if len(q.deleted) != 1 || q.received[0].MaxNumberOfMessages != 1 {
		t.Errorf("%v %+v", q.deleted, q.received[0])
	}
	// 10, 20 and 40 ms.
	if waited := time.Since(start); waited < 70*time.Millisecond {
		t.Errorf("waited %s in all", waited)
	}
}

func TestStopping(t *testing.T) {
	q := &queue{batches: [][]string{{"in hand", "the next"}, {"another batch"}}}
	run(t, q, Worker{Handle: func(ctx context.Context, _ types.Message) error {
		q.stop()
		return ctx.Err() // Not cancelled with the worker.
	}})
	if want := []string{"receipt in hand"}; !reflect.DeepEqual(q.deleted, want) {
		t.Error(q.deleted)
	}
}

func TestStoppingWhileWaitingToRetry(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer stop()
	done := make(chan bool)
	go func() {
		(&Worker{Client: &queue{failures: 1000}, Backoff: time.Hour, Logger: slog.New(slog.DiscardHandler)}).Run(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("still waiting")
	}
}
