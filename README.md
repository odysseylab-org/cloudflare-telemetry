# cloudflare-telemetry

[![CI](https://github.com/odysseylab-org/cloudflare-telemetry/actions/workflows/ci.yml/badge.svg)](https://github.com/odysseylab-org/cloudflare-telemetry/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A lightweight, single-binary, SIEM-agnostic telemetry collector for Cloudflare Free, Pro, Business, and Enterprise plans.

`cloudflare-telemetry` polls Cloudflare's GraphQL Analytics and REST APIs on non-overlapping settled windows, normalizes logs and metrics into an OpenTelemetry / ECS-friendly schema with canonicalized `ray_id` values, and fans them out to **Prometheus**, **Loki**, **OTLP/HTTP**, **Syslog (LEEF 2.0 / CEF:0 / JSON)**, **Splunk HEC**, **Webhook**, or **stdout NDJSON**.

## System Overview

### Architecture

```
                         ┌─────────────────────────────────────┐
                         │        Cloudflare APIs              │
                         │  GraphQL Analytics │ REST v4        │
                         └──────────────────┬──────────────────┘
                                            │
                         ┌──────────────────▼──────────────────┐
                         │        cloudflare-telemetry         │
                         │                                     │
                         │  Sources (polled per interval)      │
                         │  ├─ firewall_events (WAF logs+cnt)  │
                         │  ├─ http_groups     (edge funnel)   │
                         │  ├─ access_requests (Zero Trust)    │
                         │  ├─ audit_logs      (account audit) │
                         │  ├─ tunnel_status   (cloudflared)   │
                         │  ├─ dns_analytics   (DNS queries)   │
                         │  └─ http_1m         (Pro+ rollup)   │
                         │                                     │
                         │  Checkpoint Store                   │
                         │  └─ memory | file | loki (stateless)│
                         │                                     │
                         │  Fanout Sinks                       │
                         │  ├─ Prometheus (/metrics, /healthz) │
                         │  ├─ Loki (/loki/api/v1/push)        │
                         │  ├─ OTLP/HTTP JSON (logs & metrics) │
                         │  ├─ Syslog (LEEF 2.0 / CEF / JSON)  │
                         │  ├─ Splunk HEC (/services/collector)│
                         │  ├─ Webhook (generic REST SIEM)     │
                         │  └─ Stdout (NDJSON)                 │
                         └──────────────────┬──────────────────┘
                                            │
        ┌──────────────┬──────────────┬─────┴────────┬──────────────┐
        ▼              ▼              ▼              ▼              ▼
   Prometheus        Loki       OTLP Collector  Enterprise SIEM   stdout
  (Grafana/VM)    (Grafana)    (Alloy/Elastic/  (QRadar/Splunk/  (Docker/K8s
                                 Datadog)       Wazuh/Webhook)   log driver)
```

Key design properties:
- **Zero-dependency Go binary** (stdlib + `gopkg.in/yaml.v3`) packaged in `distroless/static-debian12:nonroot`.
- **Plan-aware capabilities probe**: automatically gates Pro+ datasets (like `httpRequests1mGroups`) on Free zones without failing startup.
- **Stateless or file-backed checkpointing**: persist watermarks to a local JSON file (`type: file`) or resume statelessly from the latest ingested timestamp in Loki (`type: loki`).
- **Canonical Ray ID normalization**: strips the `-COLO` suffix (e.g. `8f12ab34cd56ef78-IAD` → `8f12ab34cd56ef78`) so Cloudflare edge logs correlate 1:1 with reverse-proxy `CF-Ray` headers.

---

## Subdirectories & System Boundaries

- **cmd**: [`./cmd/README.md`](./cmd/README.md) - Executable CLI entrypoint (`cmd/cloudflare-telemetry`) handling flag parsing (`-config`, `-version`, `-validate`, `-healthcheck`, `-healthcheck-url`), configuration loading, structured logging setup, shared credential redaction, health/metrics server wiring, sink/client/runner wiring, and `SIGINT`/`SIGTERM` shutdown.
- **internal**: [`./internal/README.md`](./internal/README.md) - Private Go packages implementing YAML configuration (`config`), shared HTTP transport/retry/redaction (`httpclient`), sink-independent health tracking and HTTP health/readiness serving (`health`), canonical telemetry models (`model`), Cloudflare REST/GraphQL client (`cloudflare`), watermark persistence (`checkpoint`), telemetry pollers (`sources`), multi-sink fanout and exporters (`sinks`), and polling orchestration (`runner`).
- **dashboards**: Non-code Grafana dashboard assets (`dashboards/grafana-cloudflare-traefik.json`) and automated Prometheus/Loki schema-contract tests (`dashboards/dashboard_schema_test.go`).
- **examples**: Non-code example YAML and Docker Compose templates (`examples/config.example.yaml`, `examples/docker-compose.example.yml`).

## Global Invariants

- **Configuration & Fail-Fast Boot**: `config.Parse` always executes strict `yaml.Decoder` (`KnownFields(true)`) → `applyDefaults` (with Loki checkpoint inheritance) → active-field string expansion (`${VAR}`, `${VAR:-default}`, `$$`, bounded `${file:/path}` `<= 64 KiB`) → secret collection → `Validate` (`internal/config/config.go`), requiring a non-empty `cloudflare.api_token`, at least one enabled source (`Config.AnySourceEnabled`), and at least one enabled sink (`Config.AnySinkEnabled`). `main` short-circuits with exit `0` on `-version`, `-validate`, or passing `-healthcheck`, and exits `1` on startup/discovery failures (`cmd/cloudflare-telemetry/main.go`).
- **Two-Phase Transactional Checkpointing & Counter Safety**: Sources implementing `sources.Committer` stage watermarks, deduplication entries (indexed by event timestamp), and bounded host admissions during `Poll` without mutating committed state. `sinks.Fanout` separates required (`required: true`, default) from optional (`required: false`) remote sink failures and executes remote push metric sinks ahead of in-process `PrometheusSink` counters so required remote metric failures never double-count Prometheus counters while gauge-only batches still update live gauges. `runner.Runner.pollOnce` calls `Commit(commitCtx)` (5s uncancelled context) only when all required sinks succeed, and invokes `MetricHostCommitter.CommitHosts()` before `Discard()` only when local metrics were actually applied (`internal/runner/runner.go`, `internal/sinks/sink.go`, `internal/sources/source.go`).
- **Error-Aware Checkpointing & Capability-Bounded Recovery**: `checkpoint.Store.Get` returns `(time.Time, bool, error)` so `LokiStore` errors defer polling instead of triggering 24-hour backfill storms; metric-only sources use `MemoryStore` when `checkpoint.type == "loki"`; `LokiStore` preserves `<dataset>:<zoneID>` keys while mapping `zoneID -> zoneName` for multi-zone Loki queries. GraphQL sources clamp stale persisted watermarks to `now - (NotOlderThan - 60s)` (emitting `window_clamped`) and slice spans to `MaxDuration`.
- **Canonical Telemetry Schema & Cardinality Bounds**: `model.NormalizeRayID` strips `-<COLO>` suffixes and lowercases the result; `model.CanonicalizeHTTPHost` lowercases and strips default `:80`/`:443` ports for Prometheus metrics only (leaving raw `http.host` intact in Loki logs); `sources.hostLimiter` bounds per-source `http_host` cardinality (default `50` with optional `allow_hosts` pinning, collapsing overflow into `_other_`), and `sinks.PrometheusSink` enforces monotonic counters with a `5000`-series per-family cap (`cloudflare_telemetry_series_dropped_total`).
- **Unified Transport Security & Credential Redaction**: `internal/httpclient` consolidates TLS 1.2+, `http.ProxyFromEnvironment` (bypassed via `Proxy: nil` for `-healthcheck`), redirect refusal (`http.ErrUseLastResponse`), deadline-bounded retries (`Retry-After` capped at 15s in-request with `*RateLimitError` scheduler handoff), 4 KiB redacted error snippets, and shared `Redactor` scrubbing across `cloudflare`, `checkpoint/loki`, and HTTP `sinks`. HTTP log sinks enforce both count caps and a `2 MiB` serialized byte cap; Syslog chunks TCP/TLS writes to `<= 256 KiB`.
- **Sink-Independent Health, Readiness & Distroless Healthcheck**: `internal/health` decouples `Tracker` and `Server` (`/healthz` liveness, `/readyz` readiness, optional mounted `/metrics`) from `PrometheusSink`. `/healthz` stays `200` (`"degraded"`) during transient upstream outages to prevent container crash-loops, while `/readyz` returns `503` on boot failures, all-source outages, or staleness beyond `max(3*interval, 5m)`. `-healthcheck` probes local `/healthz` over loopback (`Proxy: nil`) without reading secret files.
- **Atomic File Checkpoints & Signal-Driven Shutdown**: `checkpoint.FileStore.SetBatch` persists flat `map[string]time.Time` JSON keyed by `<dataset>:<zoneID>` via temp file + `Sync` + `Close` + atomic `os.Rename`. `main` runs `health.Server` and `runner.Runner` under a shared `SIGINT`/`SIGTERM` `signal.NotifyContext` with 5-second graceful shutdown (`cmd/cloudflare-telemetry/main.go`).

## Global Side Effects

- **Outbound Cloudflare API Requests**: `cloudflare.Client` performs authenticated REST v4 (`GET /zones`, `/accounts/{id}/access/logs/access_requests`, `/accounts/{id}/audit_logs`, `/accounts/{id}/cfd_tunnel`) and GraphQL Analytics (`POST /graphql`) requests (`internal/cloudflare/client.go`, `internal/sources/`).
- **Outbound Sink & Checkpoint Network I/O**: Enabled sinks push HTTP POST payloads (Loki, OTLP/HTTP, Splunk HEC, Webhook) or write RFC 5424 Syslog frames over UDP, TCP, or TCP+TLS (`internal/sinks/`); `checkpoint.LokiStore` queries `<loki_url>/loki/api/v1/query_range` (`internal/checkpoint/loki.go`).
- **Local HTTP Listener**: When `sinks.prometheus.enabled` is true or `health.listen_addr` is configured, `health.Server` (`internal/health/server.go`) owns the HTTP listener serving `/healthz`, `/readyz`, and mounted `/metrics`.
- **Local Disk & Process Streams**: `config.Load` reads YAML configuration from disk; `checkpoint.FileStore` creates parent directories and atomically rewrites the checkpoint JSON file; `main` configures `slog` according to `logging.output` (defaulting to `os.Stderr` when `sinks.stdout.enabled` is true, otherwise `os.Stdout`); `sinks.StdoutSink` writes NDJSON lines to its writer (default `os.Stdout`).

## System Verification

- Run: `go test ./...`
- Full test suite with race detector and coverage: `make test`
- Static analysis: `make vet`

---

## Supported Cloudflare Datasets by Plan

| Source (`sources.*`) | Cloudflare API / Dataset | Min Plan | Logs (`dataset`) | Prometheus Metrics |
|---|---|---|---|---|
| `firewall_events` | GraphQL `firewallEventsAdaptive` | **Free** | `firewall` | `cloudflare_zone_waf_events_total{zone,http_host,country,action,source}` |
| `http_groups` | GraphQL `httpRequestsAdaptiveGroups` | **Free** | — | `cloudflare_zone_requests_total{zone,http_host,country,edge_status,reached_origin,security_action}` |
| `access_requests` | REST `/accounts/{id}/access/logs/access_requests` | **Free** (Zero Trust) | `access` | `cloudflare_access_requests_total{account,app_uid,allowed,country}` |
| `audit_logs` | REST `/accounts/{id}/audit_logs` | **Free** | `audit` | `cloudflare_audit_events_total{account,action,interface}` |
| `tunnel_status` | REST `/accounts/{id}/cfd_tunnel` | **Free** (Zero Trust) | `tunnel` (on state change) | `cloudflare_tunnel_up{account,tunnel_name}`, `cloudflare_tunnel_connections{account,tunnel_name,colo,client_version}` |
| `dns_analytics` | GraphQL `dnsAnalyticsAdaptiveGroups` | **Free** | — | `cloudflare_zone_dns_queries_total{zone,query_type,response_code}` |
| `http_1m` | GraphQL `httpRequests1mGroups` | **Pro+** | — | `cloudflare_zone_requests_1m_total{zone,status}` |

> **Why `http_host` instead of `host`?** `cloudflare_zone_requests_total` and `cloudflare_zone_waf_events_total` intentionally use the `http_host` label to avoid Prometheus renaming `host` to `exported_host` when scrape configs attach a target `host` label.

### Exporter Health & Delivery Metrics

Exposed on `/metrics` when `sinks.prometheus.enabled` is true (active source/sink/checkpoint error counters are pre-initialized to `0` at startup so PromQL `increase()` alerts fire on the first failure):
- `cloudflare_telemetry_info{version}` — build version gauge (value `1`)
- `cloudflare_telemetry_last_success_timestamp_seconds{source}` — Unix timestamp of the last fully successful poll cycle per source
- `cloudflare_telemetry_poll_errors_total{source}` — cumulative fetch/poll error counter per source (excludes sink and checkpoint errors; zero-initialized at startup)
- `cloudflare_telemetry_poll_duration_seconds{source}` — gauge of the most recent poll duration in seconds
- `cloudflare_telemetry_source_events_total{source}` — cumulative log events fetched per source
- `cloudflare_telemetry_sink_events_total{sink,status="ok|error"}` — cumulative log events delivered (or failed) per log sink
- `cloudflare_telemetry_sink_deliveries_total{sink,signal="logs|metrics",required="true|false",status="ok|error"}` — cumulative batch delivery outcomes across all log and metric sinks (zero-initialized at startup)
- `cloudflare_telemetry_checkpoint_operations_total{op="get|set",status="ok|error"}` — cumulative checkpoint lookup (`LokiStore.Get`) and commit (`Commit`) outcomes (zero-initialized at startup)
- `cloudflare_telemetry_loss_events_total{source,reason="truncated|window_clamped|host_overflow|dedupe_evict|poll_overrun"}` — explicit counter of lossy boundaries (lazy on first event)
- `cloudflare_telemetry_series_dropped_total{family}` — cumulative counter series dropped after reaching the 5,000-series per-family cap

### Health Endpoints & Distroless `-healthcheck`

When `sinks.prometheus.enabled` is true (on `sinks.prometheus.listen_addr`) or standalone `health.listen_addr` is configured:
- **`GET /healthz` (liveness):** Returns `200` (`"starting"`, `"ok"`, or `"degraded"` during transient upstream outages so Docker does not crash-loop) and `503` (`"unhealthy"`) on startup zone discovery failure or zero active sources.
- **`GET /readyz` (readiness):** Returns `200` (`"ok"`) only once running with active sources, at least one success, zero sources failing without prior success, not all sources failing, and no source stale beyond `max(3*interval, 5m)`; otherwise `503`.
- **Native CLI probe:** `cloudflare-telemetry -healthcheck -config /etc/cloudflare-telemetry/config.yaml` (or `-healthcheck-url http://127.0.0.1:9108/healthz`) probes `/healthz` directly over loopback (`Proxy: nil`, `3s` timeout) without reading secret files or validating Cloudflare credentials.

### Configuration Features (`v0.3.0`)

- **Safe Secret Expansion & Secret Files:** Active string fields support `${VAR}` (required), `${VAR:-default}`, `$$` (literal `$`), and `${file:/path}` (reads regular non-empty files `<= 64 KiB`, following container secret symlinks). YAML is decoded with `KnownFields(true)` before expansion.
- **Per-Sink Isolation (`required: true|false`):** Set `required: false` on optional remote sinks (`otlp`, `loki`, `syslog`, `splunk_hec`, `webhook`) so outages are logged and metered without blocking checkpoints, degrading `/readyz`, or replaying events into healthy sibling sinks.
- **Pinned Hosts (`allow_hosts`):** Pre-admit canonicalized hostnames on `sources.firewall_events.allow_hosts` and `sources.http_groups.allow_hosts` so core hosts cannot be displaced by scanner floods.
- **Operational Logging & Heartbeat:** Set `logging.output` to `"stdout"`, `"stderr"`, or `""` (automatically switches `slog` to `stderr` when `sinks.stdout.enabled` is true). Routine zero-event polls log at `DEBUG`; `len(events) > 0`, recoveries, and `logging.heartbeat_interval` heartbeats (including `unhealthy_sources`) log at `INFO`.

### Upgrading from `v0.2.1` to `v0.3.0` & Rollback

1. **Run `-validate` before upgrading:** `v0.3.0` rejects unknown YAML keys (`KnownFields(true)`), requires literal YAML values for non-string fields (`bool`, `int`, durations), leaves unbraced `$VAR` literal, removes unused `max_hosts` on `access_requests`/`audit_logs`, removes 4 unimplemented `http_groups.dimensions`, and requires non-empty unique `zones[].name` when `zones:` is specified. Run `cloudflare-telemetry -validate -config /path/to/config.yaml` before rollout.
2. **Update PromQL alerts:** `cloudflare_telemetry_poll_errors_total` now counts fetch/poll errors only. Add alerts on `cloudflare_telemetry_sink_deliveries_total{status="error"}` and `cloudflare_telemetry_checkpoint_operations_total{status="error"}` for sink and checkpoint failures.
3. **Re-import Grafana dashboard:** Re-import `dashboards/grafana-cloudflare-traefik.json` for the Panel 16 `http_host` filter fix and updated Loki `| json` field descriptions.
4. **Rollback to `v0.2.1`:** Remove any `v0.3.0`-only YAML keys/syntax (`${file:/path}`, `${VAR:-default}`, `$$`, `required`, `sinks.loki.headers`, `checkpoint.loki_tenant_id`/`loki_headers`/`loki_max_lookback`, `logging.output`, `health.listen_addr`, `allow_hosts`); existing `checkpoints.json` files and Loki streams remain fully backward-compatible.

---

## Minimal Cloudflare API Token Permissions

Create a **Custom API Token** in the Cloudflare Dashboard with **Read-only** permissions scoped only to the account and zones you want to observe:

| Scope | Permission | Access | Required For |
|---|---|---|---|
| **Zone** | Zone → Zone | Read | Zone auto-discovery |
| **Zone** | Zone → Analytics | Read | `firewall_events`, `http_groups`, `dns_analytics`, `http_1m` |
| **Account** | Account → Account Analytics | Read | Account-level GraphQL metadata (optional) |
| **Account** | Account → Audit Logs | Read | `audit_logs` |
| **Account** | Account → Access: Audit Logs | Read | `access_requests` |
| **Account** | Account → Cloudflare One Connector: cloudflared | Read | `tunnel_status` *(labeled **Cloudflare One Connectors** in some dashboard versions)* |

Notes:
- `firewall_events`, `http_groups`, `dns_analytics`, and `http_1m` all query Cloudflare's GraphQL Analytics API and require `Zone → Analytics → Read`.
- No **Edit** or **Write** permissions are required for any source.

---

## Quick Start

Pre-built multi-arch images (`linux/amd64`, `linux/arm64`) are published to GHCR at `ghcr.io/odysseylab-org/cloudflare-telemetry`, or you can install from source with `go install github.com/odysseylab-org/cloudflare-telemetry/cmd/cloudflare-telemetry@latest`.

1. Copy [`examples/config.example.yaml`](examples/config.example.yaml) to `config.yaml` and enable the sources/sinks you need.
2. Copy [`examples/docker-compose.example.yml`](examples/docker-compose.example.yml) to `docker-compose.yml`.
3. Export your token and start:

```bash
export CLOUDFLARE_API_TOKEN="cfut_..."
export CLOUDFLARE_ACCOUNT_ID="your-account-id"
export CLOUDFLARE_ZONE_ID="your-zone-id"

docker compose up -d
```

Verify health and metrics:

```bash
curl -s http://localhost:9108/healthz
curl -s http://localhost:9108/metrics | grep cloudflare_
```

---

## SIEM & Observability Integration Examples

### Grafana Stack (Prometheus + Loki + Grafana Alloy)

Direct Prometheus scrape + native Loki push (with stateless Loki checkpointing so no volume is needed):

```yaml
checkpoint:
  type: "loki"
  loki_url: "http://loki:3100"
  loki_job: "cloudflare"

sinks:
  prometheus:
    enabled: true
    listen_addr: ":9108"
    path: "/metrics"
  loki:
    enabled: true
    endpoint: "http://loki:3100/loki/api/v1/push"
    labels:
      job: "cloudflare"
```

Or forward via **Grafana Alloy** OTLP receiver:

```yaml
sinks:
  otlp:
    enabled: true
    logs_endpoint: "http://alloy:4318/v1/logs"
    metrics_endpoint: "http://alloy:4318/v1/metrics"
    service_name: "cloudflare-telemetry"
```

### Elastic (Elasticsearch / Elastic APM OTLP)

```yaml
sinks:
  otlp:
    enabled: true
    logs_endpoint: "https://<deployment>.apm.<region>.elastic-cloud.com:443/v1/logs"
    metrics_endpoint: "https://<deployment>.apm.<region>.elastic-cloud.com:443/v1/metrics"
    service_name: "cloudflare-telemetry"
    headers:
      Authorization: "Bearer ${ELASTIC_APM_SECRET_TOKEN}"
```

### IBM QRadar / ArcSight / Wazuh / Graylog (Syslog — LEEF 2.0, CEF:0, JSON)

Stream normalized Cloudflare security and audit events over RFC5424 Syslog using `udp`, `tcp`, or `tcp+tls` (with automatic reconnect on write failure):

```yaml
sinks:
  syslog:
    enabled: true
    network: "tcp+tls"                    # udp, tcp, or tcp+tls
    address: "qradar.example.com:6514"    # 514 for udp/tcp, 6514 for tcp+tls
    format: "leef"                        # leef (IBM QRadar LEEF 2.0), cef (CEF:0), or json
    tag: "cloudflare-telemetry"
    tls_insecure_skip_verify: false
```

- **`leef`**: IBM QRadar LEEF 2.0 (`LEEF:2.0|OdysseyLab|cloudflare-telemetry|v0.3.0|<eventID>|\t...`) with tab-delimited `devTime`, `src`, `dst`, `url`, `action`, `cfRayId`, `dataset`, `zone`, and `usrName` fields.
- **`cef`**: ArcSight / Wazuh / Graylog CEF:0 (`CEF:0|OdysseyLab|cloudflare-telemetry|v0.3.0|<dataset>|<name>|<sev>|...`) with CEF-escaped extension pairs.
- **`json`**: compact JSON payload of the normalized event inside the RFC5424 message.

### Splunk (Native HEC or OpenTelemetry Collector)

Send batched events directly to **Splunk HTTP Event Collector (HEC)** with automatic 429/5xx retry and `HTTP_PROXY` support:

```yaml
sinks:
  splunk_hec:
    enabled: true
    endpoint: "https://splunk.example.com:8088/services/collector/event"
    token: "${SPLUNK_HEC_TOKEN}"
    index: "cloudflare"
    source: "cloudflare-telemetry"
    sourcetype: "cloudflare:telemetry"
    batch_size: 500
    tls_insecure_skip_verify: false
```

Alternatively, forward both logs and metrics via the **Splunk Distribution of OpenTelemetry Collector** (`4318`):

```yaml
sinks:
  otlp:
    enabled: true
    logs_endpoint: "http://splunk-otel-collector:4318/v1/logs"
    metrics_endpoint: "http://splunk-otel-collector:4318/v1/metrics"
    service_name: "cloudflare-telemetry"
```

### Generic REST / Webhook SIEM

Push batched JSON events to any HTTP/REST SIEM or ingestion pipeline (Sentinel custom connector, Cribl, Vector, Fluentd, Panther, or custom APIs):

```yaml
sinks:
  webhook:
    enabled: true
    endpoint: "https://siem.example.com/api/v1/events"
    batch_size: 500
    wrap_field: "events"                  # optional: sends {"events": [...]} instead of a raw JSON array
    headers:
      Authorization: "Bearer ${SIEM_WEBHOOK_TOKEN}"
```

### Datadog (OTLP Ingest via Datadog Agent)

Enable `otlp_config.receiver.protocols.http` on the Datadog Agent (`4318`) and configure:

```yaml
sinks:
  otlp:
    enabled: true
    logs_endpoint: "http://datadog-agent:4318/v1/logs"
    metrics_endpoint: "http://datadog-agent:4318/v1/metrics"
    service_name: "cloudflare-telemetry"
```

---

## Reverse-Proxy `CF-Ray` Correlation Guide

Every request proxied through Cloudflare includes the `CF-Ray: <16-hex>-<COLO>` header (for example `8f12ab34cd56ef78-IAD`). `cloudflare-telemetry` normalizes `ray_id` to the lowercase 16-hex prefix (`8f12ab34cd56ef78`), allowing instant end-to-end correlation between Cloudflare WAF/Access logs and your origin reverse proxy.

### Traefik (v3)

Keep `Cf-Ray` and `Cf-Ipcountry` in JSON access logs (`traefik.yml`):

```yaml
accessLog:
  format: json
  fields:
    defaultMode: keep
    headers:
      defaultMode: drop
      names:
        Cf-Ray: keep
        Cf-Ipcountry: keep
        Cf-Connecting-Ip: keep
```

Query both Cloudflare and Traefik logs in Loki by ray prefix:

```logql
{job=~"cloudflare|docker"} |= "8f12ab34cd56ef78"
```

### Nginx

Add `$http_cf_ray` and `$http_cf_ipcountry` to a JSON `log_format`:

```nginx
log_format cf_json escape=json '{'
  '"time":"$time_iso8601",'
  '"host":"$host",'
  '"method":"$request_method",'
  '"uri":"$request_uri",'
  '"status":$status,'
  '"client_ip":"$http_cf_connecting_ip",'
  '"cf_country":"$http_cf_ipcountry",'
  '"cf_ray":"$http_cf_ray"'
'}';

access_log /var/log/nginx/access.log cf_json;
```

### Caddy

Caddy's default structured JSON access logs automatically capture request headers under `request.headers.Cf-Ray` and `request.headers.Cf-Ipcountry` when `log` is enabled:

```caddyfile
example.com {
    log {
        output stdout
        format json
    }
    reverse_proxy app:8080
}
```

---

## License

MIT © 2026 Odyssey Lab. See [LICENSE](LICENSE).
