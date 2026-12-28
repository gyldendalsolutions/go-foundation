// Package sqsworker works through the messages on an SQS queue.
package sqsworker

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

const (
	// The longest SQS lets a receive wait for messages, and the longest it
	// keeps a received message hidden.
	maxWaitTime          = 20 * time.Second
	maxVisibilityTimeout = 12 * time.Hour

	defaultWaitTime       = maxWaitTime
	defaultBatchSize      = 1
	defaultMessageTimeout = time.Minute
	// After a failed receive the next waits, longer each time.
	defaultBackoff = time.Second
	maxBackoff     = 30 * time.Second
	// How long deleting a handled message, or handing messages back, may take.
	cleanupTimeout = 10 * time.Second
)

// Client is what a worker needs of *sqs.Client.
type Client interface {
	ReceiveMessage(context.Context, *sqs.ReceiveMessageInput, ...func(*sqs.Options)) (*sqs.ReceiveMessageOutput, error)
	DeleteMessage(context.Context, *sqs.DeleteMessageInput, ...func(*sqs.Options)) (*sqs.DeleteMessageOutput, error)
}

// Releaser hands messages back to the queue: *sqs.Client is one.
type Releaser interface {
	ChangeMessageVisibilityBatch(context.Context, *sqs.ChangeMessageVisibilityBatchInput, ...func(*sqs.Options)) (*sqs.ChangeMessageVisibilityBatchOutput, error)
}

// Handler does what a message says. A message is taken off the queue when the
// error is nil, or one from Discard. With any other error it is received again
// once its visibility timeout is over, until the queue gives up on it and moves
// it to its dead-letter queue. SQS may deliver a message twice, so doing it
// again must do no harm.
type Handler func(ctx context.Context, message types.Message) error

// Discard has a message taken off the queue although it was not handled,
// because trying again would not help. It is logged as an error.
func Discard(reason error) error { return &discardError{reason} }

type discardError struct{ reason error }

func (e *discardError) Error() string { return e.reason.Error() }
func (e *discardError) Unwrap() error { return e.reason }

// Outcome is what became of a message, as Observe is told.
type Outcome string

const (
	// Handled, and taken off the queue.
	Handled Outcome = "handled"
	// Discarded, and taken off the queue.
	Discarded Outcome = "discarded"
	// Not handled, or not taken off the queue: it is received again once its
	// visibility timeout is over.
	Failed Outcome = "failed"
	// Left when the worker stopped: it is received again once its visibility
	// timeout is over.
	Interrupted Outcome = "interrupted"
	// Handed back to the queue when the worker stopped, to be received again at
	// once (Release).
	Released Outcome = "released"
)

// Worker works through a queue, one message at a time. Client, QueueURL and
// Handle are required.
//
// By default, a worker told to stop finishes the message in hand, within
// MessageTimeout, and leaves the rest of its batch to be received again once
// their visibility timeout is over. Messages that take long to handle, with a
// visibility timeout to match, are better served by Interrupt and Release.
type Worker struct {
	Client   Client
	QueueURL string
	Handle   Handler
	// Logger is told what happens to the messages; nil is slog.Default().
	Logger *slog.Logger
	// MessageTimeout is how long handling one message may take; 0 is a minute.
	// The queue's visibility timeout must be longer than it takes to handle a
	// whole batch, or messages are handled twice.
	MessageTimeout time.Duration
	// VisibilityTimeout is how long a received message stays hidden from other
	// receivers, asked of each receive; 0 is the queue's own. SQS takes whole
	// seconds, from 1 to 12 hours: it is rounded up to a second, and longer is
	// 12 hours.
	VisibilityTimeout time.Duration
	// BatchSize is how many messages to receive at once, 10 at most; 0 is one.
	// More is faster for messages that take little time. But the visibility
	// timeout of all of them runs from when they were received, not from when
	// their turn comes.
	BatchSize int32
	// AttributeNames are the message attributes to receive, "All" for every
	// one; none by default.
	AttributeNames []string
	// WaitTime is how long a receive waits for a message to arrive; 0 is 20
	// seconds, the most SQS allows, and longer is 20 seconds. It is rounded up
	// to a second: a receive that does not wait at all, with an empty queue,
	// would be followed by the next at once. Shorter is for tests.
	WaitTime time.Duration
	// Backoff is how long to wait after a first failed receive; 0 is a second.
	Backoff time.Duration
	// Interrupt has a stop cancel the context of the message in hand, rather
	// than let it finish. For messages that may take minutes: the handler must
	// give up when its context is done, and leave nothing half done that
	// handling the message again would not mend.
	Interrupt bool
	// Release, when set, hands back to the queue, when the worker stops, the
	// message interrupted and the rest of its batch, so they are received
	// again at once rather than when their visibility timeout is over.
	// Usually the Client.
	Release Releaser
	// Observe, when set, is told what became of each message, for metrics.
	Observe func(ctx context.Context, message types.Message, outcome Outcome)
}

// Run works until ctx is done. See Worker for what becomes of the messages in
// hand then.
func (w *Worker) Run(ctx context.Context) {
	logger := w.logger()
	logger.Info("queue worker started", "queue_url", w.QueueURL)
	defer logger.Info("queue worker stopped")

	waitTime := seconds(logger, "WaitTime", cmp.Or(w.WaitTime, defaultWaitTime), maxWaitTime)
	// 0, the queue's own, is left out of the request.
	var visibilityTimeout int32
	if w.VisibilityTimeout > 0 {
		visibilityTimeout = seconds(logger, "VisibilityTimeout", w.VisibilityTimeout, maxVisibilityTimeout)
	}
	first := cmp.Or(w.Backoff, defaultBackoff)
	backoff := first
	for ctx.Err() == nil {
		received, err := w.Client.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{
			QueueUrl:              &w.QueueURL,
			MaxNumberOfMessages:   cmp.Or(w.BatchSize, defaultBatchSize),
			WaitTimeSeconds:       waitTime,
			VisibilityTimeout:     visibilityTimeout,
			MessageAttributeNames: w.AttributeNames,
		})
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			logger.Error("receiving from the queue failed", "error", err, "retry_in", backoff.String())
			select {
			case <-ctx.Done():
			case <-time.After(backoff):
			}
			backoff = min(2*backoff, max(first, maxBackoff))
			continue
		}
		backoff = first
		w.work(ctx, received.Messages)
	}
}

// work handles a batch in turn, until ctx is done.
func (w *Worker) work(ctx context.Context, messages []types.Message) {
	for i, message := range messages {
		if ctx.Err() != nil || !w.handle(ctx, message) {
			w.leave(ctx, messages[i:])
			return
		}
	}
}

// handle handles a message, and is false when it was interrupted.
func (w *Worker) handle(ctx context.Context, message types.Message) bool {
	logger := w.logger().With("message_id", aws.ToString(message.MessageId))
	parent := context.WithoutCancel(ctx)
	if w.Interrupt {
		parent = ctx
	}
	handling, cancel := context.WithTimeout(parent, cmp.Or(w.MessageTimeout, defaultMessageTimeout))
	defer cancel()
	outcome := Handled
	if err := w.Handle(handling, message); err != nil {
		var discarded *discardError
		switch {
		case w.Interrupt && ctx.Err() != nil:
			logger.Info("handling the message was interrupted", "error", err)
			return false
		case errors.As(err, &discarded):
			logger.Error("discarding the message", "error", err)
			outcome = Discarded
		default:
			logger.Error("handling the message failed; it will be received again", "error", err)
			w.observe(ctx, message, Failed)
			return true
		}
	}
	// With time of its own, even when stopping: the message was handled, and
	// must not be handled again.
	deleting, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if _, err := w.Client.DeleteMessage(deleting, &sqs.DeleteMessageInput{
		QueueUrl: &w.QueueURL, ReceiptHandle: message.ReceiptHandle}); err != nil {
		logger.Error("deleting the message from the queue failed; it will be received again", "error", err)
		outcome = Failed
	}
	w.observe(ctx, message, outcome)
	return true
}

// leave is what becomes of the messages in hand when the worker stops: they
// are handed back with Release, and otherwise left for their visibility
// timeout. A batch is no more than SQS takes in one call.
func (w *Worker) leave(ctx context.Context, messages []types.Message) {
	released := make([]bool, len(messages))
	if w.Release != nil {
		entries := make([]types.ChangeMessageVisibilityBatchRequestEntry, len(messages))
		for i, message := range messages {
			entries[i] = types.ChangeMessageVisibilityBatchRequestEntry{
				Id: aws.String(strconv.Itoa(i)), ReceiptHandle: message.ReceiptHandle, VisibilityTimeout: 0}
		}
		releasing, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		output, err := w.Release.ChangeMessageVisibilityBatch(releasing, &sqs.ChangeMessageVisibilityBatchInput{
			QueueUrl: &w.QueueURL, Entries: entries})
		cancel()
		if err != nil {
			w.logger().Warn("handing messages back to the queue failed", "messages", len(messages), "error", err)
		} else {
			for _, entry := range output.Successful {
				if i, err := strconv.Atoi(aws.ToString(entry.Id)); err == nil && i >= 0 && i < len(messages) {
					released[i] = true
				}
			}
			for _, entry := range output.Failed {
				w.logger().Warn("handing a message back to the queue failed",
					"code", aws.ToString(entry.Code), "error", aws.ToString(entry.Message))
			}
		}
	}
	for i, message := range messages {
		if released[i] {
			w.observe(ctx, message, Released)
		} else {
			w.observe(ctx, message, Interrupted)
		}
	}
}

func (w *Worker) observe(ctx context.Context, message types.Message, outcome Outcome) {
	if w.Observe != nil {
		w.Observe(context.WithoutCancel(ctx), message, outcome)
	}
}

// seconds is a positive duration as SQS takes it: whole seconds, rounded up,
// and no more than limit, which a longer one is said to be cut to.
func seconds(logger *slog.Logger, name string, d, limit time.Duration) int32 {
	if d > limit {
		logger.Warn(name+" is longer than SQS allows; using the longest", "asked", d.String(), "using", limit.String())
		d = limit
	}
	return int32((d + time.Second - 1) / time.Second)
}

func (w *Worker) logger() *slog.Logger {
	return cmp.Or(w.Logger, slog.Default())
}
