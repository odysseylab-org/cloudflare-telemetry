# internal/config

## Overview

Package `config` defines the YAML configuration schema for `cloudflare-telemetry`—covering Cloudflare credentials/zones, 7 telemetry sources, checkpoint storage, 7 output sinks, logging, and standalone health serving—and implements decode-first strict YAML parsing (`KnownFields(true)`), active-field placeholder and secret-file expansion (`${VAR}`, `${VAR:-default}`, `$$`, `${file:/path}`), secret collection for redaction, and strict bounds validation.

## Interface

- `[config.go:Config]` — Top-level config struct with `Cloudflare`, `Sources`, `Checkpoint`, `Sinks`, `Logging`, `Health`, plus non-YAML `Secrets []string` and `Warnings []string`.
- `[config.go:AllowedHTTPDimensions]` / `[config.go:DefaultHTTPDimensions]` — The 5 supported baseline GraphQL dimensions for `http_groups`.
- `[config.go:Load]` / `[config.go:Parse]` — Strictly decode YAML (`KnownFields(true)`), apply defaults and Loki checkpoint inheritance, expand active string fields, collect secrets, and validate.
- `[config.go:Config.Validate]` — Validates credentials, active URL schemes, positive numeric/duration bounds (preserving `logging.heartbeat_interval < 0` as the disable sentinel), zone uniqueness, account-source requirements, `http_groups.dimensions`, `logging.output`, and `health.listen_addr` conflicts.
- `[config.go:Config.EffectiveHealthListenAddr]` / `[config.go:LoadHealthListenAddr]` — Resolves the active health HTTP listen address without reading secret files or validating Cloudflare credentials (for `-healthcheck`).
- `[config.go:Config.AnySourceEnabled]` / `AnyAccountSourceEnabled` / `AnyZoneSourceEnabled` / `AnySinkEnabled` — Active-section predicates.
- `IsRequired() bool` on remote sink configs (`OTLPSinkConfig`, `LokiSinkConfig`, `SyslogSinkConfig`, `SplunkHECSinkConfig`, `WebhookSinkConfig`) — Defaults to `true` when `Required == nil`.

## Invariants

- Raw YAML bytes are decoded with `yaml.Decoder.KnownFields(true)` BEFORE any environment variable or secret file is read, preventing YAML injection and preserving original YAML line numbers on decode errors.
- Placeholder expansion runs only on active configuration sections; unbraced `$VAR` is left literal, `$$` yields `$`, `${VAR}` fails if unset/empty, `${VAR:-default}` falls back when unset/empty, and `${file:/path}` reads regular non-empty files `<= 64 KiB` (following symlinks).
- `Config.Secrets` collects active credentials, `${file:/path}` values, and sensitive HTTP headers (excluding `X-Scope-OrgID`) for registration with `httpclient.Redactor`.
- When `checkpoint.type == "loki"` and `sinks.loki.enabled` is true, omitted `loki_tenant_id`, `loki_headers`, and `loki_job` inherit from `sinks.loki`; mismatched explicit jobs emit a `Config.Warnings` entry.

## Side Effects

- `Load` and `LoadHealthListenAddr` read the YAML config file from disk; active `${file:/path}` placeholders read secret files from disk; `${VAR}` / `${VAR:-default}` read process environment variables via `os.LookupEnv`.

## Verification

- Run: `go test -race -count=1 ./internal/config`
