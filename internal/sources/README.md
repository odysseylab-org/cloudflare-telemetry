# internal/sources

## Overview

Package `sources` implements the 7 Cloudflare REST and GraphQL telemetry pollers (`firewall_events`, `http_groups`, `dns_analytics`, `http_1m`, `access_requests`, `audit_logs`, `tunnel_status`), two-phase transactional staging (`Committer`, `MetricHostCommitter`), capability-clamped and sliced polling windows (`WindowBounds`, `settledWindow`), bounded pagination with same-second anti-wedge advancement, event-timestamp deduplication pruning (`pruneSeen`), and canonicalized bounded `http_host` cardinality limiting (`hostLimiter`).

## Interface

- `type Source interface` / `type Committer interface` / `type MetricHostCommitter interface` `[source.go]`.
- `type LossObserver func(source, reason string, n float64)` / `type WindowBounds struct` / `type WindowResult struct` `[source.go]`.
- `NewFirewallEventsSource(..., cfg config.FirewallEventsSourceConfig, ...)`: Multi-page GraphQL poller (up to `maxEventPages = 10` and `maxEventsPerPoll = 10000`), supporting `SetCapabilities` and `SetLossObserver` `[firewall_events.go]`.
- `NewHTTPGroupsSource`, `NewDNSAnalyticsSource`, `NewHTTP1mSource`: Settled-window GraphQL rollup pollers supporting `SetCapabilities` and `SetLossObserver`, committing atomically via `checkpoint.SetMany` `[http_groups.go]`, `[dns_analytics.go]`, `[http_1m.go]`.
- `NewAccessRequestsSource`, `NewAuditLogsSource`: Multi-page REST event pollers supporting `SetLossObserver` and partial-page delivery on mid-pagination errors `[access_requests.go]`, `[audit_logs.go]`.
- `NewTunnelStatusSource`: Checkpointless account tunnel status gauge/change-event poller implementing Committer for in-memory transition staging `[tunnel_status.go]`.

## Invariants

- All checkpoint-backed sources propagate `Store.Get` errors immediately instead of falling back to a 24-hour lookback.
- GraphQL sources clamp stale persisted watermarks to `now - (NotOlderThan - SafetyMargin)` (emitting `window_clamped`), silently cap cold starts, and slice spans to `MaxDuration`.
- `firewall_events` and `access_requests` apply the same-second anti-wedge rule (`cursor = pageMaxTS + 1s`, emitting `truncated`) when a full page shares one second.
- `pruneSeen` runs after inserting newly committed event-timestamp keys and evicts the oldest entries down to 75% capacity (`dedupe_evict`) rather than clearing the entire map.
- `model.CanonicalizeHTTPHost` is applied to Prometheus metric labels and `hostLimiter` (with optional `allow_hosts` pre-admission and empty-host skipping) while raw `http.host` values remain intact in `LogEvent.Attributes`.
- `http_groups` accepts only the 5 baseline dimensions in `config.AllowedHTTPDimensions` and emits `reached_origin="unknown"` if `originResponseStatus` is omitted.

## Side Effects

- Executes Cloudflare REST/GraphQL requests via `cloudflare.Client` and commits watermarks via `checkpoint.Store` / `checkpoint.SetMany`.

## Verification

- Run: `go test -race -count=1 ./internal/sources`
