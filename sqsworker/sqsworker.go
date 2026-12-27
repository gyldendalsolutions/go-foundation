// Package sqsworker works through the messages on an SQS queue.
package sqsworker

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

const (
	// The longest SQS lets a receive wait for messages.
	waitSeconds           = 20
	defaultBatchSize      = 1
	defaultMessageTimeout = time.Minute
	// After a failed receive the next waits, longer each time.
	defaultBackoff = time.Second
	maxBackoff     = 30 * time.Second
)

// Client is what a worker needs of *sqs.Client.
type Client interface {
	ReceiveMessage(context.Context, *sqs.ReceiveMessageInput, ...func(*sqs.Options)) (*sqs.ReceiveMessageOutput, error)
	DeleteMessage(context.Context, *sqs.DeleteMessageInput, ...func(*sqs.Options)) (*sqs.DeleteMessageOutput, error)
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

// Worker works through a queue, one message at a time. Client, QueueURL and
// Handle are required.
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
	// BatchSize is how many messages to receive at once, 10 at most; 0 is one.
	// More is faster for messages that take little time. But the visibility
	// timeout of all of them runs from when they were received, not from when
	// their turn comes.
	BatchSize int32
	// AttributeNames are the message attributes to receive, "All" for every
	// one; none by default.
	AttributeNames []string
	// Backoff is how long to wait after a first failed receive; 0 is a second.
	Backoff time.Duration
}

// Run works until ctx is done, and finishes the message in hand first. The rest
// of a batch goes to another worker once its visibility timeout is over.
func (w *Worker) Run(ctx context.Context) {
	logger := w.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.Info("queue worker started", "queue_url", w.QueueURL)
	defer logger.Info("queue worker stopped")

	first := cmp.Or(w.Backoff, defaultBackoff)
	backoff := first
	for ctx.Err() == nil {
		received, err := w.Client.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{
			QueueUrl:              &w.QueueURL,
			MaxNumberOfMessages:   cmp.Or(w.BatchSize, defaultBatchSize),
			WaitTimeSeconds:       waitSeconds,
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
		for _, message := range received.Messages {
			if ctx.Err() != nil {
				return
			}
			w.handle(context.WithoutCancel(ctx), logger.With("message_id", aws.ToString(message.MessageId)), message)
		}
	}
}

func (w *Worker) handle(ctx context.Context, logger *slog.Logger, message types.Message) {
	handling, cancel := context.WithTimeout(ctx, cmp.Or(w.MessageTimeout, defaultMessageTimeout))
	defer cancel()
	if err := w.Handle(handling, message); err != nil {
		var discarded *discardError
		if !errors.As(err, &discarded) {
			logger.Error("handling the message failed; it will be received again", "error", err)
			return
		}
		logger.Error("discarding the message", "error", err)
	}
	// With time of its own: the message was handled, however long that took.
	deleting, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := w.Client.DeleteMessage(deleting, &sqs.DeleteMessageInput{
		QueueUrl: &w.QueueURL, ReceiptHandle: message.ReceiptHandle}); err != nil {
		logger.Error("deleting the message from the queue failed; it will be received again", "error", err)
	}
}
