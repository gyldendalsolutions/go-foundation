package sqsworker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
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
	released []string
	// releaseFails has handing back fail for the receipts listed.
	releaseFails []string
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

func (q *queue) ChangeMessageVisibilityBatch(ctx context.Context, input *sqs.ChangeMessageVisibilityBatchInput, _ ...func(*sqs.Options)) (*sqs.ChangeMessageVisibilityBatchOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var output sqs.ChangeMessageVisibilityBatchOutput
	for _, entry := range input.Entries {
		if entry.VisibilityTimeout != 0 || slices.Contains(q.releaseFails, *entry.ReceiptHandle) {
			output.Failed = append(output.Failed, types.BatchResultErrorEntry{Id: entry.Id, Code: aws.String("ReceiptHandleIsInvalid")})
			continue
		}
		q.released = append(q.released, *entry.ReceiptHandle)
		output.Successful = append(output.Successful, types.ChangeMessageVisibilityBatchResultEntry{Id: entry.Id})
	}
	return &output, nil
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

func TestTheReceiveAsked(t *testing.T) {
	handle := func(context.Context, types.Message) error { return nil }
	for _, tc := range []struct {
		visibility, wait         time.Duration
		wantVisibility, wantWait int32
	}{
		{time.Hour, time.Second, 3600, 1},
		// Without them, the queue's own visibility timeout, and the longest wait.
		{0, 0, 0, 20},
		// Rounded up: a wait of 0 would have the worker ask again at once,
		// and a visibility timeout of 0 would be the queue's own.
		{500 * time.Millisecond, 10 * time.Millisecond, 1, 1},
		{1500 * time.Millisecond, 1500 * time.Millisecond, 2, 2},
		// SQS refuses more, and every receive would fail.
		{13 * time.Hour, time.Minute, 43200, 20},
	} {
		q := &queue{}
		run(t, q, Worker{VisibilityTimeout: tc.visibility, WaitTime: tc.wait, Handle: handle})
		if first := q.received[0]; first.VisibilityTimeout != tc.wantVisibility || first.WaitTimeSeconds != tc.wantWait {
			t.Errorf("%s, %s: asked %d, %d", tc.visibility, tc.wait, first.VisibilityTimeout, first.WaitTimeSeconds)
		}
	}
}

// outcomes records what Observe is told, by message body.
type outcomes map[string]Outcome

func (o outcomes) observe(_ context.Context, message types.Message, outcome Outcome) {
	o[*message.Body] = outcome
}

func TestEveryOutcomeIsObserved(t *testing.T) {
	q := &queue{batches: [][]string{{"good", "failing", "useless", "in hand", "the next"}}}
	observed := outcomes{}
	run(t, q, Worker{BatchSize: 10, Observe: observed.observe, Handle: func(ctx context.Context, message types.Message) error {
		switch *message.Body {
		case "failing":
			return errors.New("the database is down")
		case "useless":
			return Discard(errors.New("not JSON"))
		case "in hand":
			q.stop()
		}
		return nil
	}})
	want := outcomes{"good": Handled, "failing": Failed, "useless": Discarded, "in hand": Handled, "the next": Interrupted}
	if !reflect.DeepEqual(observed, want) {
		t.Error(observed)
	}
	if len(q.released) != 0 {
		t.Error("released without Release:", q.released)
	}
}

func TestInterruptingAndReleasing(t *testing.T) {
	q := &queue{batches: [][]string{{"done", "in hand", "the next", "the last"}}, releaseFails: []string{"receipt the last"}}
	observed := outcomes{}
	run(t, q, Worker{BatchSize: 10, MessageTimeout: time.Hour, Interrupt: true, Release: q, Observe: observed.observe,
		Handle: func(ctx context.Context, message types.Message) error {
			if *message.Body == "in hand" {
				q.stop()
				<-ctx.Done() // Cancelled with the worker, not after an hour.
				return ctx.Err()
			}
			return nil
		}})
	if want := []string{"receipt done"}; !reflect.DeepEqual(q.deleted, want) {
		t.Error("deleted", q.deleted)
	}
	if want := []string{"receipt in hand", "receipt the next"}; !reflect.DeepEqual(q.released, want) {
		t.Error("released", q.released)
	}
	want := outcomes{"done": Handled, "in hand": Released, "the next": Released, "the last": Interrupted}
	if !reflect.DeepEqual(observed, want) {
		t.Error(observed)
	}
}

func TestAnInterruptedMessageThatFinishesIsDeleted(t *testing.T) {
	q := &queue{batches: [][]string{{"in hand", "the next"}}}
	run(t, q, Worker{Interrupt: true, Release: q, BatchSize: 10, Handle: func(ctx context.Context, message types.Message) error {
		q.stop()
		return nil // Done before it noticed.
	}})
	if !reflect.DeepEqual(q.deleted, []string{"receipt in hand"}) || !reflect.DeepEqual(q.released, []string{"receipt the next"}) {
		t.Error(q.deleted, q.released)
	}
}
