# internal/runner

## Overview

Package `runner` orchestrates Cloudflare zone discovery and capability probing, schedules per-source polling with deterministic startup stagger, timer-reset pacing, phase-scoped deadlines, and error-classified backoff, dispatches normalized logs and metrics through `sinks.Fanout`, coordinates transactional checkpoint commit/discard, and reports health and self-telemetry through narrow `HealthReporter` and `MetricsRecorder` interfaces.

## Interface

- `[runner.go:MetricsRecorder]`: Narrow self-telemetry recording interface (`InitSources`, `InitSinks`, `RecordSourcePoll`, `RecordSinkDelivery`, `RecordCheckpointOp`, `RecordLossEvent`).
- `[runner.go:HealthReporter]`: Narrow lifecycle/health interface (`RegisterSources`, `SetPhase`, `RecordPoll`, `UnhealthySources`), defaulting to `health.NewTracker()` and overridable via `SetHealthReporter`.
- `[runner.go:New]`: Constructs `Runner`, safely normalizing typed-nil `MetricsRecorder` interfaces to `nil`.
- `[runner.go:Runner.Run]`: Executes startup zone discovery (retried 5× when zone sources are enabled; skipped for account-only configs), wires `SetZoneNames`/`SetOpObserver` directly onto `checkpoint.Store` (assigning `MemoryStore` to metric-only sources when `checkpoint.type == "loki"`), pre-initializes health and self-telemetry counters, logs redacted startup inventory, and runs source/heartbeat workers until `ctx` cancellation.

## Invariants

- Startup zone discovery fails fast (`PhaseDiscoveryFailed`) if enabled zone-scoped sources cannot resolve any active zones after 5 bounded retries.
- Each poll executes under phase-scoped deadlines (`fetchCtx`, fixed 45s `deliverCtx`, 5s `context.WithoutCancel` `commitCtx`) with reset-after-poll `time.Timer` pacing (recording `poll_overrun` when cycle duration exceeds `interval`).
- Optional (`required: false`) sink failures are logged and metered via `DeliveryObserver` but excluded from `Commit`/`Discard`, health degradation, `cloudflare_telemetry_poll_errors_total`, and backoff.
- `cloudflare_telemetry_poll_errors_total` records fetch/poll errors only; checkpoint commit outcomes increment `cloudflare_telemetry_checkpoint_operations_total`.
- Routine zero-event polls log at `DEBUG`, while `len(events) > 0`, error-to-healthy recoveries, and heartbeats (including `unhealthy_sources`) log at `INFO`.

## Side Effects

- Polls Cloudflare sources concurrently, dispatches to sinks via `Fanout`, commits watermarks, and emits structured `slog` logs.

## Verification

- Run: `go test -race -count=1 ./internal/runner`
