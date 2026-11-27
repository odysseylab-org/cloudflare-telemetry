# cloudflare-telemetry

[![CI](https://github.com/odysseylab-org/cloudflare-telemetry/actions/workflows/ci.yml/badge.svg)](https://github.com/odysseylab-org/cloudflare-telemetry/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A lightweight, single-binary, SIEM-agnostic telemetry collector for Cloudflare Free, Pro, Business, and Enterprise plans.

`cloudflare-telemetry` polls Cloudflare's GraphQL Analytics and REST APIs on non-overlapping settled windows, normalizes logs and metrics into an OpenTelemetry / ECS-friendly schema with canonicalized `ray_id` values, and fans them out to **Prometheus**, **Loki**, **OTLP/HTTP**, **Syslog (LEEF 2.0 / CEF:0 / JSON)**, **Splunk HEC**, **Webhook**, or **stdout NDJSON**.

## Architecture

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

Always exposed on `/metrics` when the Prometheus sink is enabled:
- `cloudflare_telemetry_info{version}` — build version gauge (value `1`)
- `cloudflare_telemetry_last_success_timestamp_seconds{source}` — Unix timestamp of the last successful poll per source
- `cloudflare_telemetry_poll_errors_total{source}` — cumulative poll error counter per source
- `cloudflare_telemetry_poll_duration_seconds{source}` — gauge of the most recent poll duration in seconds
- `cloudflare_telemetry_source_events_total{source}` — cumulative log events fetched per source
- `cloudflare_telemetry_sink_events_total{sink,status="ok|error"}` — cumulative log events delivered (or failed) per sink

### Operational Logging & Health Heartbeat

`cloudflare-telemetry` emits structured JSON (or text) operational logs via `slog`:
- **Source poll logs**: logged at `INFO` whenever a poll fetches events or metrics (`source`, `events_fetched`, `metrics_fetched`, `duration_ms`, `status="ok"`), and at `WARN` on poll failure.
- **Per-sink delivery logs**: logged at `INFO` on every log sink batch delivery (`sink`, `events_sent`, `duration_ms`, `status="ok"`), and at `WARN` on delivery error (`sink`, `events_attempted`, `duration_ms`, `status="error"`, `error`).
- **System health heartbeat**: controlled by `logging.heartbeat_interval` (defaults to `5m`; set to a negative duration such as `-1s` to disable). Periodically logs `INFO` with `msg="system health heartbeat"`, `status="healthy"|"degraded"`, `uptime`, `sources_total`, `sources_healthy`, `events_ingested_total`, `sink_deliveries_ok`, and `sink_deliveries_failed`.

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

- **`leef`**: IBM QRadar LEEF 2.0 (`LEEF:2.0|OdysseyLab|cloudflare-telemetry|0.1|<eventID>|\t...`) with tab-delimited `devTime`, `src`, `dst`, `url`, `action`, `cfRayId`, `dataset`, `zone`, and `usrName` fields.
- **`cef`**: ArcSight / Wazuh / Graylog CEF:0 (`CEF:0|OdysseyLab|cloudflare-telemetry|0.1|<dataset>|<name>|<sev>|...`) with CEF-escaped extension pairs.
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
