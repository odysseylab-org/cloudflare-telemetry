# internal/model

## Overview

Package `model` defines the canonical, SIEM-agnostic data structures for normalized Cloudflare telemetry log records (`LogEvent`) and metric observations (`MetricSample`, `MetricType`), along with `NormalizeRayID` and `CanonicalizeHTTPHost` for consistent correlation and bounded metric cardinality across sources and downstream sinks.

## Interface

- `type MetricType string`: String enum distinguishing monotonic counters from point-in-time gauges `[event.go:MetricType]`.
- `const MetricCounter MetricType = "counter"`: Counter metric type constant `[event.go:MetricCounter]`.
- `const MetricGauge MetricType = "gauge"`: Gauge metric type constant `[event.go:MetricGauge]`.
- `type LogEvent struct`: Normalized, SIEM-agnostic log record struct with exported fields `[event.go:LogEvent]`:
  - `Timestamp time.Time` (`json:"timestamp"`) `[event.go:LogEvent.Timestamp]`
  - `Dataset string` (`json:"dataset"`) `[event.go:LogEvent.Dataset]`
  - `Zone string` (`json:"zone,omitempty"`) `[event.go:LogEvent.Zone]`
  - `ZoneID string` (`json:"zone_id,omitempty"`) `[event.go:LogEvent.ZoneID]`
  - `AccountID string` (`json:"account_id,omitempty"`) `[event.go:LogEvent.AccountID]`
  - `RayID string` (`json:"ray_id,omitempty"`) `[event.go:LogEvent.RayID]`
  - `Severity string` (`json:"severity,omitempty"`) `[event.go:LogEvent.Severity]`
  - `Message string` (`json:"message,omitempty"`) `[event.go:LogEvent.Message]`
  - `Attributes map[string]any` (`json:"attributes,omitempty"`) `[event.go:LogEvent.Attributes]`
- `type MetricSample struct`: Single counter delta or gauge observation struct (no struct tags) with exported fields `[event.go:MetricSample]`:
  - `Name string` `[event.go:MetricSample.Name]`
  - `Help string` `[event.go:MetricSample.Help]`
  - `Type MetricType` `[event.go:MetricSample.Type]`
  - `Labels map[string]string` `[event.go:MetricSample.Labels]`
  - `Value float64` `[event.go:MetricSample.Value]`
  - `Timestamp time.Time` `[event.go:MetricSample.Timestamp]`
- `func NormalizeRayID(raw string) string`: Trims whitespace, strips any suffix from the first `-` when found at index `> 0`, and lowercases the result `[event.go:NormalizeRayID]`.
- `func CanonicalizeHTTPHost(raw string) string`: Trims whitespace, lowercases, splits host/port via `net.SplitHostPort` to strip default `:80`/`:443` ports (returning bare IPv6 without brackets when a default port is stripped while preserving non-default ports), and trims trailing `.` from the host portion for metric labels `[event.go:CanonicalizeHTTPHost]`.

## Invariants

- `NormalizeRayID` trims leading and trailing whitespace via `strings.TrimSpace` and returns `""` when the trimmed string is empty `[event.go:NormalizeRayID]`.
- `NormalizeRayID` strips from the first `'-'` byte onward only when `strings.IndexByte(s, '-') > 0` (preserving a leading `'-'` at index `0` rather than returning an empty slice) `[event.go:NormalizeRayID]`.
- `NormalizeRayID` always returns a lowercased string via `strings.ToLower` with no leading or trailing whitespace and does not enforce hex format or 16-character length `[event.go:NormalizeRayID]`.
- `CanonicalizeHTTPHost` returns `""` for empty/whitespace-only inputs, splits ports before trimming trailing root dots so `EXAMPLE.COM.:80` normalizes to `example.com`, strips default `:80`/`:443` ports, and preserves non-default ports `[event.go:CanonicalizeHTTPHost]`.

## Side Effects

- None

## Verification

- Run: `go test ./...`
