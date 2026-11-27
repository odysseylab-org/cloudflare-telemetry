# Contributing to cloudflare-telemetry

Thank you for contributing to `cloudflare-telemetry`! This project is intentionally lightweight (Go standard library + `gopkg.in/yaml.v3`) so it remains easy to audit, build, and deploy anywhere.

## Development Prerequisites

- **Go 1.24+** (for native builds and tests), **or**
- **Docker** (for running tests and builds via the `golang:1.24` toolchain with zero local Go setup)

## Common Commands

Use the `Makefile` targets for local verification:

```bash
make fmt          # Format Go files with gofmt -s
make vet          # Run go vet ./...
make test         # Run go test -race -count=1 ./...
make build        # Build ./bin/cloudflare-telemetry
make docker-build # Build the distroless container image
make docker-test  # Run go vet + race tests inside golang:1.24
```

## Adding a New Cloudflare Source

1. **Implement `sources.Source`** in `internal/sources/<name>.go`:
   - `Name() string`
   - `Interval() time.Duration`
   - `Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error)`
   - Use `settledWindow(...)` in `internal/sources/source.go` for GraphQL aggregate datasets to avoid double-counting unsettled edge buckets.
   - Normalize Ray IDs via `model.NormalizeRayID` and avoid reserved Prometheus target labels (e.g., use `http_host` instead of `host`).
2. **Add configuration** in `internal/config/config.go`:
   - Add the source config field under `SourcesConfig`, apply sane defaults in `applyDefaults()`, and include it in `AnySourceEnabled()`.
3. **Wire it up** in `cmd/cloudflare-telemetry/main.go`:
   - Register the source when enabled (and gate Pro+/Enterprise datasets via the startup capabilities probe if applicable).
4. **Write tests** in `internal/sources/`:
   - Use `httptest.NewServer` with sanitized fixture payloads (never real account IDs, zone IDs, IPs, or tokens).
   - Cover empty windows, pagination/limits, checkpoint advancement, and API error handling.
5. **Update docs & examples**:
   - Document the dataset, minimum plan, emitted metrics/logs, and required API token permission in `README.md` and `examples/config.example.yaml`.

## Adding a New Sink

1. **Implement `sinks.LogSink` and/or `sinks.MetricSink`** in `internal/sinks/<name>.go`:
   - `WriteLogs(ctx context.Context, events []model.LogEvent) error`
   - `WriteMetrics(ctx context.Context, samples []model.MetricSample) error`
   - Optionally implement `Name() string` so `Fanout` error messages identify the sink clearly.
2. **Add configuration & validation** in `internal/config/config.go`:
   - Add the sink struct under `SinksConfig`, apply defaults in `applyDefaults()`, validate required fields in `Validate()`, and include it in `AnySinkEnabled()`.
3. **Register with `sinks.Fanout`** in `cmd/cloudflare-telemetry/main.go`.
4. **Write tests** in `internal/sinks/` verifying request encoding, headers, timeouts, and error propagation.
5. **Update `README.md` and `examples/config.example.yaml`**.

## Pull Request Expectations

- Keep PRs focused on a single change or feature.
- Avoid introducing new third-party Go dependencies unless strictly necessary; prefer the Go standard library.
- Ensure `make vet`, `make test`, and `make docker-build` pass before opening a PR.
- Update `README.md` and `examples/` whenever configuration fields, metrics, or permissions change.
- Never commit API tokens, real zone/account identifiers, or production logs.
