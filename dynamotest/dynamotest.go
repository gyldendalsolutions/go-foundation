// Package dynamotest connects tests to DynamoDB Local.
//
//	docker run --rm -d -p 127.0.0.1:8001:8000 amazon/dynamodb-local:3.3.2 \
//	    -jar DynamoDBLocal.jar -inMemory -sharedDb -disableTelemetry
package dynamotest

import (
	"context"
	"crypto/rand"
	"net"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
)

// EndpointVariable is where DynamoDB Local is, when it is not where the
// service's tests expect it.
const EndpointVariable = "DYNAMODB_TEST_ENDPOINT"

// Client is a client of DynamoDB Local at fallback, the port the service's
// docker compose file gives it, or at DYNAMODB_TEST_ENDPOINT. The test is
// skipped when nothing answers there.
func Client(t testing.TB, fallback string) *dynamodb.Client {
	t.Helper()
	endpoint := os.Getenv(EndpointVariable)
	if endpoint == "" {
		endpoint = fallback
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" {
		t.Fatalf("%q is not the URL of a DynamoDB Local", endpoint)
	}
	connection, err := net.DialTimeout("tcp", parsed.Host, time.Second)
	if err != nil {
		t.Skipf("no DynamoDB Local at %s: %v", endpoint, err)
	}
	connection.Close()
	return dynamodb.New(dynamodb.Options{
		Region:       "eu-west-1",
		BaseEndpoint: &endpoint,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
		}),
	})
}

// TableName is a name for a table of the test's own. The table, which the
// service's own code should create, is deleted after the test.
func TableName(t testing.TB, client *dynamodb.Client) string {
	name := "test-" + rand.Text()
	t.Cleanup(func() {
		// Not t.Context(), which is done by now.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = client.DeleteTable(ctx, &dynamodb.DeleteTableInput{TableName: &name})
	})
	return name
}
