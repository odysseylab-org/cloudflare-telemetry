package model

import (
	"net"
	"strings"
	"time"
)

// MetricType distinguishes monotonic counters from point-in-time gauges.
type MetricType string

const (
	MetricCounter MetricType = "counter"
	MetricGauge   MetricType = "gauge"
)

// LogEvent is the normalized, SIEM-agnostic log record emitted by any Cloudflare source.
// Attributes follow OpenTelemetry / ECS-friendly dotted naming so downstream sinks
// (OTLP, Loki, Elastic, Splunk, Datadog, NDJSON) receive consistent fields.
type LogEvent struct {
	Timestamp  time.Time      `json:"timestamp"`
	Dataset    string         `json:"dataset"` // firewall, access, audit, tunnel
	Zone       string         `json:"zone,omitempty"`
	ZoneID     string         `json:"zone_id,omitempty"`
	AccountID  string         `json:"account_id,omitempty"`
	RayID      string         `json:"ray_id,omitempty"` // canonical 16-hex prefix without -COLO suffix
	Severity   string         `json:"severity,omitempty"`
	Message    string         `json:"message,omitempty"`
	Attributes map[string]any `json:"attributes,omitempty"`
}

// MetricSample represents a single counter delta or gauge observation.
// For MetricCounter, Value is the delta to add to the monotonic counter.
// For MetricGauge, Value is the current absolute value.
type MetricSample struct {
	Name      string
	Help      string
	Type      MetricType
	Labels    map[string]string
	Value     float64
	Timestamp time.Time
}

// NormalizeRayID strips the optional Cloudflare colo suffix (e.g. "-IAD") and
// lowercases the 16-hex ray identifier so Cloudflare GraphQL/REST events match
// reverse-proxy CF-Ray headers 1-to-1.
func NormalizeRayID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.IndexByte(s, '-'); idx > 0 {
		s = s[:idx]
	}
	return strings.ToLower(s)
}

// CanonicalizeHTTPHost normalizes an HTTP host header value for Prometheus
// metric labels: it trims whitespace, lowercases, strips default :80/:443 ports
// (emitting bare IPv6 addresses without brackets when a default port is stripped),
// preserves non-default ports, and trims trailing DNS root dots from the host.
func CanonicalizeHTTPHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(s)
	if err == nil {
		host = strings.TrimRight(host, ".")
		if host == "" {
			return ""
		}
		if port == "80" || port == "443" {
			return host
		}
		return net.JoinHostPort(host, port)
	}
	// No valid host:port split; strip brackets if bare bracketed IPv6, and trim trailing dots.
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := s[1 : len(s)-1]
		if ip := net.ParseIP(inner); ip != nil {
			return inner
		}
	}
	return strings.TrimRight(s, ".")
}
