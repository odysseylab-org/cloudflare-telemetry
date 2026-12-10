# internal/health

## Overview

Package `health` provides sink-independent lifecycle and per-source health tracking (`Tracker`), an optional HTTP health/readiness/metrics server (`Server`), and loopback `-healthcheck` client helpers (`ResolveLocalHealthURLs`, `RunHealthcheck`). It has no dependencies on `cloudflare`, `sinks`, or `checkpoint`.

## Interface

- `type Phase string`: Collector lifecycle phase (`PhaseStarting`, `PhaseRunning`, `PhaseDiscoveryFailed`) `[server.go:Phase]`.
- `type ErrorClass string`: Bounded 5-value per-source error classification (`ErrorNone`, `ErrorAuth`, `ErrorRateLimited`, `ErrorPoll`, `ErrorSink`, `ErrorCheckpoint`) `[server.go:ErrorClass]`.
- `type SourceSpec struct` / `type SourceHealthJSON struct` / `type HealthEnvelope struct` / `type Snapshot struct`: Shared health status types `[server.go:SourceSpec]`, `[server.go:HealthEnvelope]`.
- `type Tracker struct`: Thread-safe health state tracker (`NewTracker`, `RegisterSources`, `SetPhase`, `RecordPoll`, `UnhealthySources`, `Snapshot`) `[server.go:Tracker]`.
- `type Server struct`: Optional HTTP listener serving `/healthz`, `/readyz`, and an optional mounted `/metrics` handler (`NewServer`, `MountMetrics`, `Handler`, `Start`, `Addr`, `Shutdown`) `[server.go:Server]`.
- `func ResolveLocalHealthURLs(listenAddr string) ([]string, error)`: Maps bind addresses (`:port`, `0.0.0.0:port`, `[::]:port`, or explicit host:port) to loopback `/healthz` URLs `[server.go:ResolveLocalHealthURLs]`.
- `func RunHealthcheck(ctx context.Context, targetURLs []string, timeout time.Duration) error`: Probes `/healthz` over loopback with `Proxy: nil` `[server.go:RunHealthcheck]`.

## Invariants

- `/healthz` and `/readyz` accept `GET` and `HEAD` only (`405` otherwise) and emit identical JSON envelopes.
- `/healthz` (liveness) returns `200` with `"starting"`, `"ok"`, or `"degraded"` during normal operation and upstream outages so container orchestrators do not crash-loop; it returns `503` (`"unhealthy"`) on `PhaseDiscoveryFailed` or `PhaseRunning` with zero active sources.
- `/readyz` (readiness) returns `200` (`"ok"`) only when `PhaseRunning`, at least one source is registered and has succeeded, zero sources are failing without prior success, not all sources are failing, and no source is stale beyond `max(3*interval, 5m)`.
- `RunHealthcheck` always uses `httpclient.NewLoopbackClient` (`Proxy: nil`) so container egress proxy variables cannot break loopback healthchecks.

## Side Effects

- `Server.Start` binds a TCP listener on `listenAddr` and serves HTTP requests until context cancellation or `Shutdown`.
- `RunHealthcheck` sends HTTP `GET` requests to local loopback URLs.

## Verification

- Run: `go test -race -count=1 ./internal/health`
