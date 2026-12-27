# go-foundation

What our Go services have in common: login tokens, monitoring, and running an HTTP server or a queue worker.

**Only code that at least two services need, and that must behave the same in all of them, belongs here.** A service's own rules, routes and settings stay in the service. So does support for anything we are moving away from.

## Packages

| Package | What it does |
| --- | --- |
| `jwt` | Verifies site tokens (from myaccount and the other sites) and service tokens (from `auth-service`), with fixed keys or a JWKS |
| `jwt/jwttest` | Signs tokens and publishes keys in tests |
| `apikey` | Checks API keys in constant time |
| `telemetry` | Installs OpenTelemetry for traces and metrics |
| `logging` | JSON logs with `log/slog`, with the trace and span of each line |
| `httpserver` | Graceful shutdown, access log, panic recovery, the client's address, and the `healthcheck` command |
| `env` | Reads settings from the environment and reports every mistake at once |
| `memlimit` | Sets Go's memory limit from the container's (`MEMORY_LIMIT_BYTES`) |
| `sqsworker` | Works through an SQS queue |
| `userdeletion` | Reads the messages that ask services to delete a user |
| `cassandra` | Connects to Amazon Keyspaces with AWS credentials, or to a local Cassandra |
| `cassandra/cassandratest`, `dynamotest` | Connect tests to Scylla and DynamoDB Local |

Each package can be used on its own, and only what a service imports ends up in its binary.

## Example

```go
func serve(ctx context.Context, getenv func(string) string) error {
	level := new(slog.LevelVar)
	logger := logging.New(os.Stdout, level)

	r := env.New(getenv)
	level.Set(env.Parse(r, "LOG_LEVEL", slog.LevelInfo, logging.ParseLevel))
	port := r.Port("PORT", "8000")
	keys := apikey.New(r.Strings("API_KEYS", nil))
	jwksURL := r.Required("STACK_AUTH_JWKS_URL")
	audiences := jwt.AudiencesFrom(r, "MyService")
	issuers := jwt.IssuersFrom(r, jwt.StackAuthService)
	telemetryConfig := telemetry.ConfigFrom(r)
	if err := r.Err(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	if err := memlimit.Set(getenv, logger); err != nil {
		return err
	}
	providers, err := telemetry.Setup(ctx, telemetry.Options{
		ServiceName: "my-service", Config: telemetryConfig, Logger: logger})
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	defer providers.Shutdown()

	published := jwt.NewPublishedKeys(jwksURL, jwt.KeysOptions{Logger: logger})
	tokens := jwt.NewServiceTokenVerifier(jwt.ServiceTokens{
		Published: published, Audiences: audiences, Issuers: issuers})

	handler := httpserver.AccessLog(routes(keys, tokens), httpserver.AccessLogOptions{
		Logger: logger,
		Skip:   func(r *http.Request) bool { return r.URL.Path == "/healthz" },
	})
	return httpserver.Serve(ctx, &http.Server{
		Addr:         ":" + port,
		Handler:      otelhttp.NewHandler(handler, "my-service"),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}, httpserver.Options{Logger: logger, Drain: 5 * time.Second})
}
```

## Using it in a service

The repository is private, so Go must fetch it from GitHub directly:

```sh
go env -w GOPRIVATE='github.com/gyldendalsolutions/*'
git config --global url."ssh://git@github.com/gyldendalsolutions/".insteadOf "https://github.com/gyldendalsolutions/"
go get github.com/gyldendalsolutions/go-foundation@latest
```

The service's CI and image build need the same, and a deploy key. `internetbook-stack-controller` does this for another private module: see its `Dockerfile` and `.github/workflows/image.yaml`.

To try a change here in a service before it is released, use a workspace next to both (`go work init ./go-foundation ./my-service`), and do not commit `go.work`.

### What to expect when moving a service

- **Log lines** are `slog`'s own: `time`, `level` and `msg`, and levels such as `WARN`. Check dashboards and alerts that select on `timestamp`, `message` or `WARNING`.
- **`LOG_LEVEL`** must be `DEBUG`, `INFO`, `WARN` or `ERROR`. `WARNING` and `CRITICAL` stop the service at startup.
- **`OPENTELEMETRY_DEBUG`** is not read. Use `OTEL_TRACES_EXPORTER=console` and `OTEL_METRICS_EXPORTER=console`.
- **`client_addr`** is the last public address in `X-Forwarded-For`. Some services logged the first, which the client can make up.
- **Tokens** are checked by the rules below, whatever the service did before.

### Rules for tokens

They are the same in every service, and only `aud` and `iss` can be configured. An exception needs proof that a real client depends on it, and goes in here for all services, with the reason and when it can be removed.

| | Site tokens | Service tokens |
|---|---|---|
| Signed by | the sites, myaccount among them (`ServiceJWTHelper` in `systime_common_php`) | `auth-service` |
| `alg` | `Ed25519`, and `EdDSA` until the sites have moved | `Ed25519` |
| `kid` | optional until the sites send it | required |
| `aud`, by default | `InternetbookServices` | the service's own name |
| `iss`, by default | `internetbook`, `myaccount`, `iquiz` | `StackAuthService` |
| Other claims that must be there | `exp`, `iat`, `sub`, `authns` | `exp`, `iat`, `sub` |

`JWT_ALLOWED_AUDIENCES` and `JWT_ALLOWED_ISSUERS`, both JSON lists, set which `aud` and `iss` a service accepts. A list replaces the default, so to add one, list the usual ones as well: `["InternetbookServices", "NewAudience"]`. An empty list stops the service at startup.

The `iss` of a site token is the site's installation type in lower case. A site of a new type is refused until it is added.

The clock may be 30 seconds off, for `exp`, `nbf` and `iat` alike. Published keys must have `alg` `Ed25519` and `use` `sig`. They are fetched every hour, and the known ones are kept for as long as fetching fails.

`JWT_ALGORITHMS`, `JWT_ALLOWED_ALGORITHMS` and `JWT_LEEWAY` do nothing for these tokens. Remove them from the service and its chart, unless it checks another kind with them, as `highlevel-stackapi` does Entra's.

## Releasing

Tag the commit on `main` with the next version, such as `v0.2.0`, and push the tag. Until `v1.0.0`, a new minor version may break its users, and a patch version may not.

## Tests

```sh
docker run --rm -d -p 9042:9042 scylladb/scylla:2026.3.1 --smp 1 --memory 1G --overprovisioned 1 --developer-mode 1
docker run --rm -d -p 127.0.0.1:8001:8000 amazon/dynamodb-local:3.3.2 -jar DynamoDBLocal.jar -inMemory -sharedDb -disableTelemetry
go test -race ./...
```

Without the databases, the tests that need them are skipped. `CASSANDRA_TEST_HOST`, `CASSANDRA_TEST_PORT` and `DYNAMODB_TEST_ENDPOINT` point to databases elsewhere.
