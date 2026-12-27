package cassandra

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/aws/aws-sdk-go-v2/aws"
)

// SigV4 authenticates to Amazon Keyspaces with AWS credentials rather than a
// password: the server sends a nonce, and the answer is a SigV4 signature over
// it. In a pod the credentials are the IRSA web identity, through the AWS
// SDK's default chain; there is no password anywhere.
//
// It is the exchange AWS's own plugins implement (cassandra-sigv4 for Python,
// which our Python services used, and aws-sigv4-auth-cassandra-gocql-driver-plugin);
// written out here rather than taken from the latter, which is built against
// the older gocql module.
type SigV4 struct {
	Region      string
	Credentials aws.CredentialsProvider
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

const (
	sigV4InitialResponse = "SigV4\x00\x00"
	sigV4NonceKey        = "nonce="
	sigV4NonceLength     = 32
	sigV4Timestamp       = "2006-01-02T15:04:05.000Z"
	credentialsTimeout   = 10 * time.Second
)

// Challenge answers the server's AUTHENTICATE with the initial response, and
// hands the nonce challenge that follows to a signing step.
func (a SigV4) Challenge([]byte) ([]byte, gocql.Authenticator, error) {
	return []byte(sigV4InitialResponse), sigV4Signer(a), nil
}

func (a SigV4) Success([]byte) error { return nil }

type sigV4Signer SigV4

func (a sigV4Signer) Challenge(challenge []byte) ([]byte, gocql.Authenticator, error) {
	nonce, err := extractNonce(challenge)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), credentialsTimeout)
	defer cancel()
	credentials, err := a.Credentials.Retrieve(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("sigv4: AWS credentials: %w", err)
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	return []byte(signedResponse(a.Region, nonce, credentials, now().UTC())), nil, nil
}

func (a sigV4Signer) Success([]byte) error { return nil }

func extractNonce(challenge []byte) (string, error) {
	_, after, found := strings.Cut(string(challenge), sigV4NonceKey)
	if !found || len(after) < sigV4NonceLength {
		return "", errors.New("sigv4: no nonce in the server's challenge")
	}
	return after[:sigV4NonceLength], nil
}

func signedResponse(region, nonce string, credentials aws.Credentials, t time.Time) string {
	timestamp := t.Format(sigV4Timestamp)
	date := t.Format("20060102")
	scope := date + "/" + region + "/cassandra/aws4_request"
	nonceHash := sha256.Sum256([]byte(nonce))
	// Already in sorted order, as the canonical query string has to be.
	query := strings.Join([]string{
		"X-Amz-Algorithm=AWS4-HMAC-SHA256",
		"X-Amz-Credential=" + credentials.AccessKeyID + "%2F" + url.QueryEscape(scope),
		"X-Amz-Date=" + url.QueryEscape(timestamp),
		"X-Amz-Expires=900",
	}, "&")
	canonicalRequest := "PUT\n/authenticate\n" + query + "\nhost:cassandra\n\nhost\n" + hex.EncodeToString(nonceHash[:])
	requestHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + timestamp + "\n" + scope + "\n" + hex.EncodeToString(requestHash[:])

	key := []byte("AWS4" + credentials.SecretAccessKey)
	for _, part := range []string{date, region, "cassandra", "aws4_request"} {
		key = hmacSHA256(key, part)
	}
	response := "signature=" + hex.EncodeToString(hmacSHA256(key, stringToSign)) +
		",access_key=" + credentials.AccessKeyID + ",amzdate=" + timestamp
	if credentials.SessionToken != "" {
		response += ",session_token=" + credentials.SessionToken
	}
	return response
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}
