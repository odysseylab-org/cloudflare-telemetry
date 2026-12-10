# internal/sinks

## Overview

Package `sinks` defines telemetry delivery contracts (`LogSink`, `MetricSink`, `SourceMetricSink`), the multi-sink `Fanout` dispatcher with `required: true|false` isolation and counter-safe metric ordering, bounded count+byte batching (`sliceBatches`), and concrete sinks for Prometheus/OpenMetrics, Grafana Loki, OTLP/HTTP JSON, Splunk HEC, NDJSON stdout, RFC 5424 Syslog (LEEF 2.0 / CEF:0 / JSON), and generic HTTP webhooks.

## Interface

- `[sink.go:Fanout]`: `NewFanout`, `AddLogSink(s, required)`, `AddMetricSink(s, required)`, `SinkSpecs() []SinkSpec`, `SetDeliveryObserver(DeliveryObserver)`, `WriteLogs`, `WriteMetrics`, and `WriteSourceMetrics` returning `DispatchResult{RequiredErr, OptionalErr, LocalApplied}`.
- `[sink.go:DeliveryEvent]` / `[sink.go:DeliveryObserver]` / `[sink.go:SinkSpec]` / `[sink.go:DispatchResult]`.
- `[batch.go:sliceBatches]`: Generic count+byte batch slicer (`2 MiB` default byte cap; oversized single items flush solo).
- `[prometheus.go:PrometheusSink]`: Decoupled in-process metric store exposing `MetricsHandler() http.Handler`, `Render()`, `SetBuildInfo`, `InitSources`, `InitSinks`, `RecordSourcePoll`, `RecordSinkDelivery`, `RecordCheckpointOp`, and `RecordLossEvent`.
- `[loki.go:LokiSink]`, `[otlp.go:OTLPSink]`, `[splunk_hec.go:SplunkHECSink]`, `[webhook.go:WebhookSink]`: HTTP sinks built on `internal/httpclient` (`15s` per-attempt timeout) with `SetRedactor(*httpclient.Redactor)` and `2 MiB` byte-capped log batching; `LokiSink` supports custom `Headers` and `X-Scope-OrgID` override while keeping `formatLokiLine` raw dotted JSON keys intact.
- `[syslog.go:SyslogSink]`: Supports `SetVersion(version string)` for LEEF/CEF headers and chunks TCP/TLS writes to `<= 256 KiB`.
- `[stdout.go:StdoutSink]`: Mutex-synchronized NDJSON writer.

## Invariants

- Remote metric push sinks run before in-process `SourceMetricSink` (`PrometheusSink`). Gauge-only batches always update `PrometheusSink`, whereas counter-bearing batches mutate `PrometheusSink` only when all required remote metric sinks succeed (`LocalApplied`), preventing Prometheus counter double-counting.
- `DeliveryObserver` is invoked across `WriteLogs`, `WriteMetrics`, and `WriteSourceMetrics`.
- `formatLokiLine` always emits raw dotted attribute keys (`client.ip`, `http.host`, etc.) so Loki's `| json` stage performs `.` -> `_` normalization.
- `PrometheusSink` preserves `cloudflare_telemetry_poll_duration_seconds` as a `gauge`, pre-initializes active source/sink/checkpoint counters to zero at startup, and leaves HTTP serving and `/healthz`/`/readyz` to `internal/health`.

## Side Effects

- HTTP sinks issue bounded-retry POST requests via `internal/httpclient`; `SyslogSink` writes RFC 5424 frames over UDP/TCP/TCP+TLS; `StdoutSink` writes NDJSON lines to its `io.Writer`.

## Verification

- Run: `go test -race -count=1 ./internal/sinks`
