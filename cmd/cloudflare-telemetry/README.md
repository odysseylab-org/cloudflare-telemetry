# cmd/cloudflare-telemetry

## Overview

Package `main` is the CLI binary entrypoint for `cloudflare-telemetry`. It parses command-line flags (`-config`, `-version`, `-validate`, `-healthcheck`, `-healthcheck-url`), runs native loopback healthchecks without loading Cloudflare secrets, loads and validates YAML configuration, configures operational `slog` output streams, wires a shared `httpclient.Redactor`, initializes the checkpoint store, sinks (with `required: true|false`), `health.Tracker`/`health.Server`, `cloudflare.Client`, and `runner.Runner`, and coordinates graceful `SIGINT`/`SIGTERM` shutdown.

## Interface

- `-config` (string, default `"/etc/cloudflare-telemetry/config.yaml"`): Path to YAML config file.
- `-version` (bool): Print `cloudflare-telemetry <version>` and exit `0`.
- `-validate` (bool): Load and validate YAML config (strict `KnownFields`, active secret/env checks, bounds) and exit `0` or `1`.
- `-healthcheck` (bool): Probe local `/healthz` over loopback (`Proxy: nil`, `3s` timeout) using `-healthcheck-url` or lightweight `config.LoadHealthListenAddr`, exiting `0` on `2xx` or `1` with a single-line error on `os.Stderr`.
- `-healthcheck-url` (string): Optional explicit target URL override for `-healthcheck`.

## Invariants

- `-healthcheck` never reads `${file:/path}` secrets or validates Cloudflare credentials and bypasses `HTTP_PROXY`/`HTTPS_PROXY`.
- `setupLogger` routes operational logs to `os.Stderr` automatically when `sinks.stdout.enabled` is true unless `logging.output` is explicitly configured.
- `metricsRec` (`runner.MetricsRecorder`) is assigned only when `cfg.Sinks.Prometheus.Enabled` is true so disabled Prometheus passes a true `nil` interface to `runner.New`.
- One shared `httpclient.Redactor` seeded from `cfg.Secrets` is wired into `cloudflare.Client`, `LokiStore`, and all HTTP sinks, and `version` is injected into `cloudflare.Client`, `PrometheusSink`, and `SyslogSink`.
- `health.Server` runs whenever `cfg.EffectiveHealthListenAddr()` is enabled, mounting `PrometheusSink.MetricsHandler()` at `cfg.Sinks.Prometheus.Path` when Prometheus is enabled.

## Side Effects

- Parses CLI flags, reads config/secret files, configures process-global `slog`, starts an optional local HTTP health/metrics listener, and runs the collector until `SIGINT`/`SIGTERM`.

## Verification

- Run: `go test -race -count=1 ./cmd/cloudflare-telemetry`
