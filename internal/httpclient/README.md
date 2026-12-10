# internal/httpclient

## Overview

Package `httpclient` consolidates outbound HTTP transport construction, credential redaction, endpoint sanitization, and deadline-bounded retry execution across `cloudflare`, `checkpoint` (`LokiStore`), `sinks` (Loki, OTLP, Splunk HEC, Webhook), and `health` (`-healthcheck`).

## Interface

- `type ClientOptions struct`: Configures `Timeout`, `TLSInsecureSkipVerify`, `MaxIdleConnsPerHost` (defaults to `16`), and `DisableProxy` `[client.go:ClientOptions]`.
- `func NewClient(opts ClientOptions) *http.Client`: Builds an `*http.Client` cloning `http.DefaultTransport` with TLS 1.2+, `http.ProxyFromEnvironment` (unless `DisableProxy` is true), connection pooling, and redirect refusal (`http.ErrUseLastResponse`) `[client.go:NewClient]`.
- `func NewLoopbackClient(timeout time.Duration) *http.Client`: Builds a loopback client with `Proxy: nil` for local healthchecks `[client.go:NewLoopbackClient]`.
- `type Redactor struct`: Thread-safe secret scrubber constructed via `NewRedactor(secrets ...string)` with `Add`, `RedactString`, `SanitizeEndpoint`, `RedactHeaders`, and `SanitizeError` `[client.go:Redactor]`.
- `func IsSensitiveHeaderName(name string) bool` / `func IsGlobalSecretHeaderName(name string) bool`: Matches sensitive HTTP header names (`Authorization`, `*token*`, `*key*`, `*secret*`, `*pass*`, `*pwd*`, `Cookie`, `Proxy-Authorization`, and `X-Scope-OrgID` in header-only contexts) `[client.go:IsSensitiveHeaderName]`.
- `type RetryConfig struct`: Configures `MaxAttempts` (default `3`), `BaseDelay` (default `1s`), `MaxInRequestRetryAfter` (default `15s`), `MaxErrorBodyBytes` (default `4096`), and `MaxResponseBytes` (default `10 MiB`) `[client.go:RetryConfig]`.
- `type RateLimitError struct` / `type HTTPError struct`: Typed error structs returned by `Do` for rate-limit handoff and non-2xx responses `[client.go:RateLimitError]`, `[client.go:HTTPError]`.
- `func ParseRetryAfter(val string, now time.Time) time.Duration`: Parses integer seconds or HTTP-date `Retry-After` headers capped at `5m` `[client.go:ParseRetryAfter]`.
- `func Do(ctx, client, reqBuilder, retryCfg, redactor) ([]byte, http.Header, int, error)`: Executes requests with bounded retries on live-context transport/read errors and HTTP `408`/`429`/`5xx`, handing off long `Retry-After` waits via `*RateLimitError` `[client.go:Do]`.

## Invariants

- All clients enforce TLS 1.2+ and refuse HTTP redirects (`http.ErrUseLastResponse`).
- `Redactor.Add` ignores secret literals shorter than 8 bytes and extracts bare suffixes after `Bearer `/`Splunk ` prefixes.
- `X-Scope-OrgID` is scrubbed only in `RedactHeaders`, never registered as a global literal secret.
- Embedded URL/proxy credentials (`scheme://user:pass@`) are scrubbed from strings even when `Redactor` is `nil`.
- Error response snippets are capped at `MaxErrorBodyBytes` (default 4,096 bytes) and response bodies drain up to 64 KiB for HTTP connection reuse.

## Side Effects

- Performs outbound HTTP requests via `client.Do(req)` and reads/drains/closes `resp.Body`.
- Reads proxy configuration from environment variables unless `DisableProxy` is true.

## Verification

- Run: `go test -race -count=1 ./internal/httpclient`
