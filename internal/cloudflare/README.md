# internal/cloudflare

## Overview

Package `cloudflare` provides a stateless, proxy-aware Cloudflare v4 REST and GraphQL HTTP client built on `internal/httpclient`, with versioned `User-Agent` headers, shared credential redaction, `CF-Ray` extraction, typed GraphQL error classification, and minimal permission hints.

## Interface

- `type Client struct`: Stateless Cloudflare API client constructed via `NewClient(baseURL, token string, timeout time.Duration) *Client`, with `SetVersion(version string)` and `SetRedactor(r *httpclient.Redactor)` `[client.go:Client]`.
- `type APIError struct`: Non-2xx HTTP error carrying `StatusCode`, `Method`, `Path`, `CFRay`, and redacted `Body` `[client.go:APIError]`.
- `type GraphQLError struct` / `type GraphQLResponseError struct`: Typed GraphQL error representation decoding `Message`, `Path`, and `Extensions` while preserving `"cloudflare graphql errors: ..."` formatting `[client.go:GraphQLResponseError]`.
- `func IsAuthOrPlanError(err error) bool`: Returns `true` for HTTP `401`/`403` `*APIError` or `*GraphQLResponseError` matching structured `Extensions["code"]` (`authz`, `forbidden`, `unauthorized`, `unauthenticated`) or conservative authorization/plan error phrases `[client.go:IsAuthOrPlanError]`.
- `func RequiredPermissionHint(source string) string`: Maps each telemetry source name to its exact required Cloudflare API token permission `[client.go:RequiredPermissionHint]`.
- `func (c *Client) DiscoverZones(ctx context.Context) ([]Zone, error)`: Paginates active zones via `GET /zones?status=active` `[client.go:Client.DiscoverZones]`.
- `func (c *Client) GetREST(ctx context.Context, path string, query url.Values, out any) error`: Authenticated REST `GET` with bounded retries `[client.go:Client.GetREST]`.
- `func (c *Client) GraphQL(ctx context.Context, query string, variables map[string]any, out any) error`: Authenticated GraphQL `POST /graphql` `[client.go:Client.GraphQL]`.
- `func (c *Client) ProbeZoneCapabilities(ctx context.Context, zoneID string) (*ZoneCapabilities, error)`: Queries `viewer.zones.settings` for per-dataset `Enabled`, `MaxDuration`, `MaxNumberOfFields`, and `NotOlderThan` `[client.go:Client.ProbeZoneCapabilities]`.

## Invariants

- All HTTP transport, redirect refusal, retry/backoff, `Retry-After` capping, and error-body truncation/redaction are delegated to `internal/httpclient`.
- `*httpclient.RateLimitError` is returned untouched from `doJSON` so callers can delegate long `Retry-After` waits to per-source schedulers.
- `Client` maintains no mutable rate-limit or cooldown state across requests.

## Side Effects

- Sends outbound HTTP requests to Cloudflare REST and GraphQL endpoints using the shared `internal/httpclient` client.

## Verification

- Run: `go test -race -count=1 ./internal/cloudflare`
