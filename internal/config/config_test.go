package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseMinimalAndDefaults(t *testing.T) {
	raw := []byte(`
cloudflare:
  api_token: "test-token"
sources:
  firewall_events:
    enabled: true
sinks:
  stdout:
    enabled: true
`)

	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}

	if cfg.Cloudflare.BaseURL != "https://api.cloudflare.com/client/v4" {
		t.Errorf("BaseURL = %q, want default", cfg.Cloudflare.BaseURL)
	}
	if cfg.Cloudflare.Timeout != 30*time.Second {
		t.Errorf("Timeout = %v, want 30s", cfg.Cloudflare.Timeout)
	}

	if cfg.Sources.FirewallEvents.Interval != 2*time.Minute ||
		cfg.Sources.FirewallEvents.InitialLookback != 24*time.Hour ||
		cfg.Sources.FirewallEvents.Limit != 1000 ||
		cfg.Sources.FirewallEvents.MaxHosts != DefaultMaxHosts {
		t.Errorf("unexpected FirewallEvents defaults: %+v", cfg.Sources.FirewallEvents)
	}
	if cfg.Sources.AccessRequests.Interval != 2*time.Minute ||
		cfg.Sources.AccessRequests.InitialLookback != 24*time.Hour ||
		cfg.Sources.AccessRequests.Limit != 500 {
		t.Errorf("unexpected AccessRequests defaults: %+v", cfg.Sources.AccessRequests)
	}
	if cfg.Sources.AuditLogs.Interval != 5*time.Minute ||
		cfg.Sources.AuditLogs.InitialLookback != 24*time.Hour ||
		cfg.Sources.AuditLogs.Limit != 200 {
		t.Errorf("unexpected AuditLogs defaults: %+v", cfg.Sources.AuditLogs)
	}
	if cfg.Sources.HTTPGroups.Interval != 2*time.Minute ||
		cfg.Sources.HTTPGroups.Lag != 2*time.Minute ||
		cfg.Sources.HTTPGroups.Limit != 1000 ||
		cfg.Sources.HTTPGroups.MaxHosts != DefaultMaxHosts {
		t.Errorf("unexpected HTTPGroups defaults: %+v", cfg.Sources.HTTPGroups)
	}
	if !reflect.DeepEqual(cfg.Sources.HTTPGroups.Dimensions, DefaultHTTPDimensions) {
		t.Errorf("HTTPGroups.Dimensions = %v, want %v", cfg.Sources.HTTPGroups.Dimensions, DefaultHTTPDimensions)
	}
	if cfg.Sources.TunnelStatus.Interval != 60*time.Second {
		t.Errorf("TunnelStatus.Interval = %v, want 60s", cfg.Sources.TunnelStatus.Interval)
	}
	if cfg.Sources.DNSAnalytics.Interval != 5*time.Minute || cfg.Sources.DNSAnalytics.Lag != 2*time.Minute {
		t.Errorf("unexpected DNSAnalytics defaults: %+v", cfg.Sources.DNSAnalytics)
	}
	if cfg.Sources.HTTP1m.Interval != 2*time.Minute || cfg.Sources.HTTP1m.Lag != 2*time.Minute {
		t.Errorf("unexpected HTTP1m defaults: %+v", cfg.Sources.HTTP1m)
	}

	if cfg.Checkpoint.Type != "memory" {
		t.Errorf("Checkpoint.Type = %q, want memory", cfg.Checkpoint.Type)
	}
	if cfg.Checkpoint.LokiJob != "cloudflare" {
		t.Errorf("Checkpoint.LokiJob = %q, want cloudflare", cfg.Checkpoint.LokiJob)
	}

	if cfg.Sinks.OTLP.ServiceName != "cloudflare-telemetry" {
		t.Errorf("OTLP.ServiceName = %q, want cloudflare-telemetry", cfg.Sinks.OTLP.ServiceName)
	}
	if cfg.Sinks.Prometheus.ListenAddr != ":9108" {
		t.Errorf("Prometheus.ListenAddr = %q, want :9108", cfg.Sinks.Prometheus.ListenAddr)
	}
	if cfg.Sinks.Prometheus.Path != "/metrics" {
		t.Errorf("Prometheus.Path = %q, want /metrics", cfg.Sinks.Prometheus.Path)
	}
	if cfg.Sinks.Loki.Labels["job"] != "cloudflare" {
		t.Errorf("Loki.Labels[job] = %q, want cloudflare", cfg.Sinks.Loki.Labels["job"])
	}

	if cfg.Logging.Level != "info" || cfg.Logging.Format != "json" || cfg.Logging.HeartbeatInterval != 5*time.Minute {
		t.Errorf("unexpected Logging defaults: %+v", cfg.Logging)
	}
	if cfg.Sinks.Syslog.Network != "tcp" || cfg.Sinks.Syslog.Format != "leef" || cfg.Sinks.Syslog.Tag != "cloudflare-telemetry" {
		t.Errorf("unexpected Syslog defaults: %+v", cfg.Sinks.Syslog)
	}
	if cfg.Sinks.SplunkHEC.Source != "cloudflare-telemetry" || cfg.Sinks.SplunkHEC.SourceType != "cloudflare:telemetry" || cfg.Sinks.SplunkHEC.BatchSize != 500 {
		t.Errorf("unexpected SplunkHEC defaults: %+v", cfg.Sinks.SplunkHEC)
	}
	if cfg.Sinks.Webhook.BatchSize != 500 {
		t.Errorf("unexpected Webhook defaults: %+v", cfg.Sinks.Webhook)
	}
}

func TestParseEnvExpansionAndCustomValues(t *testing.T) {
	t.Setenv("CF_TEST_TOKEN", "expanded-secret-token")
	t.Setenv("CF_TEST_ACCOUNT", "acc-999")
	t.Setenv("CF_TEST_LOKI_URL", "http://loki.internal:3100")

	raw := []byte(`
cloudflare:
  api_token: "${CF_TEST_TOKEN}"
  account_id: "${CF_TEST_ACCOUNT}"
  base_url: "https://mock.cloudflare.local/client/v4"
  timeout: 15s
  zones:
    - id: "z1"
      name: "example.com"
sources:
  firewall_events:
    enabled: true
    max_hosts: 30
  http_groups:
    enabled: true
    interval: 1m
    lag: 30s
    limit: 250
    max_hosts: 25
    dimensions:
      - clientRequestHTTPHost
      - edgeResponseStatus
checkpoint:
  type: "loki"
  loki_url: "${CF_TEST_LOKI_URL}"
  loki_job: "custom-cf"
sinks:
  loki:
    enabled: true
    endpoint: "${CF_TEST_LOKI_URL}/loki/api/v1/push"
    labels:
      env: "prod"
  prometheus:
    enabled: true
    listen_addr: "127.0.0.1:9200"
    path: "/custom-metrics"
  otlp:
    enabled: true
    logs_endpoint: "http://otel:4318/v1/logs"
    service_name: "cf-collector"
logging:
  level: "debug"
  format: "text"
`)

	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}

	if cfg.Cloudflare.APIToken != "expanded-secret-token" {
		t.Errorf("APIToken = %q, want expanded-secret-token", cfg.Cloudflare.APIToken)
	}
	if cfg.Cloudflare.AccountID != "acc-999" {
		t.Errorf("AccountID = %q, want acc-999", cfg.Cloudflare.AccountID)
	}
	if cfg.Cloudflare.BaseURL != "https://mock.cloudflare.local/client/v4" {
		t.Errorf("BaseURL = %q", cfg.Cloudflare.BaseURL)
	}
	if cfg.Cloudflare.Timeout != 15*time.Second {
		t.Errorf("Timeout = %v, want 15s", cfg.Cloudflare.Timeout)
	}
	if len(cfg.Cloudflare.Zones) != 1 || cfg.Cloudflare.Zones[0].ID != "z1" || cfg.Cloudflare.Zones[0].Name != "example.com" {
		t.Errorf("Zones = %+v", cfg.Cloudflare.Zones)
	}

	wantDims := []string{"clientRequestHTTPHost", "edgeResponseStatus"}
	if !reflect.DeepEqual(cfg.Sources.HTTPGroups.Dimensions, wantDims) {
		t.Errorf("Dimensions = %v, want %v", cfg.Sources.HTTPGroups.Dimensions, wantDims)
	}
	if cfg.Sources.HTTPGroups.Interval != time.Minute || cfg.Sources.HTTPGroups.Lag != 30*time.Second ||
		cfg.Sources.HTTPGroups.Limit != 250 || cfg.Sources.HTTPGroups.MaxHosts != 25 {
		t.Errorf("HTTPGroups = %+v", cfg.Sources.HTTPGroups)
	}
	if cfg.Sources.FirewallEvents.MaxHosts != 30 {
		t.Errorf("FirewallEvents.MaxHosts = %d, want 30", cfg.Sources.FirewallEvents.MaxHosts)
	}

	if cfg.Checkpoint.Type != "loki" || cfg.Checkpoint.LokiURL != "http://loki.internal:3100" || cfg.Checkpoint.LokiJob != "custom-cf" {
		t.Errorf("Checkpoint = %+v", cfg.Checkpoint)
	}

	// Custom Loki labels should preserve env=prod AND backfill default job=cloudflare.
	if cfg.Sinks.Loki.Labels["env"] != "prod" || cfg.Sinks.Loki.Labels["job"] != "cloudflare" {
		t.Errorf("Loki.Labels = %+v, want env=prod and job=cloudflare", cfg.Sinks.Loki.Labels)
	}
	if cfg.Sinks.Prometheus.ListenAddr != "127.0.0.1:9200" || cfg.Sinks.Prometheus.Path != "/custom-metrics" {
		t.Errorf("Prometheus = %+v", cfg.Sinks.Prometheus)
	}
	if cfg.Sinks.OTLP.ServiceName != "cf-collector" {
		t.Errorf("OTLP.ServiceName = %q", cfg.Sinks.OTLP.ServiceName)
	}
	if cfg.Logging.Level != "debug" || cfg.Logging.Format != "text" {
		t.Errorf("Logging = %+v", cfg.Logging)
	}
}

func TestLoadFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
cloudflare:
  api_token: "file-token"
sources:
  dns_analytics:
    enabled: true
checkpoint:
  type: "file"
  file_path: "` + filepath.ToSlash(filepath.Join(dir, "state.json")) + `"
sinks:
  prometheus:
    enabled: true
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.Cloudflare.APIToken != "file-token" || cfg.Checkpoint.Type != "file" {
		t.Errorf("unexpected loaded config: %+v", cfg)
	}

	if _, err := Load(filepath.Join(dir, "does-not-exist.yaml")); err == nil {
		t.Fatal("expected error loading nonexistent file")
	}
}

func TestParseInvalidYAML(t *testing.T) {
	if _, err := Parse([]byte(":::invalid: [yaml")); err == nil {
		t.Fatal("expected error for invalid YAML")
	}
}

func TestParseValidationErrors(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantSub string
	}{
		{
			name: "missing api_token",
			yaml: `
sources:
  firewall_events:
    enabled: true
sinks:
  stdout:
    enabled: true
`,
			wantSub: "api_token",
		},
		{
			name: "no source enabled",
			yaml: `
cloudflare:
  api_token: "tok"
sinks:
  stdout:
    enabled: true
`,
			wantSub: "at least one source",
		},
		{
			name: "no sink enabled",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
`,
			wantSub: "at least one sink",
		},
		{
			name: "invalid checkpoint type",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
checkpoint:
  type: "redis"
sinks:
  stdout:
    enabled: true
`,
			wantSub: "unsupported checkpoint.type",
		},
		{
			name: "file checkpoint missing path",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
checkpoint:
  type: "file"
sinks:
  stdout:
    enabled: true
`,
			wantSub: "checkpoint.file_path",
		},
		{
			name: "loki checkpoint missing url",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
checkpoint:
  type: "loki"
sinks:
  stdout:
    enabled: true
`,
			wantSub: "checkpoint.loki_url",
		},
		{
			name: "loki sink missing endpoint",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  loki:
    enabled: true
`,
			wantSub: "sinks.loki.endpoint",
		},
		{
			name: "otlp sink missing both endpoints",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  otlp:
    enabled: true
`,
			wantSub: "sinks.otlp requires",
		},
		{
			name: "syslog sink missing address",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  syslog:
    enabled: true
`,
			wantSub: "sinks.syslog.address",
		},
		{
			name: "syslog sink invalid network",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  syslog:
    enabled: true
    address: "qradar.local:514"
    network: "sctp"
`,
			wantSub: "unsupported sinks.syslog.network",
		},
		{
			name: "syslog sink invalid format",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  syslog:
    enabled: true
    address: "qradar.local:514"
    format: "xml"
`,
			wantSub: "unsupported sinks.syslog.format",
		},
		{
			name: "splunk_hec sink missing endpoint",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  splunk_hec:
    enabled: true
    token: "hec-tok"
`,
			wantSub: "sinks.splunk_hec.endpoint",
		},
		{
			name: "splunk_hec sink missing token",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  splunk_hec:
    enabled: true
    endpoint: "https://splunk.local:8088/services/collector/event"
`,
			wantSub: "sinks.splunk_hec.token",
		},
		{
			name: "webhook sink missing endpoint",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  webhook:
    enabled: true
`,
			wantSub: "sinks.webhook.endpoint",
		},
		{
			name: "negative firewall_events max_hosts",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
    max_hosts: -1
sinks:
  stdout:
    enabled: true
`,
			wantSub: "sources.firewall_events.max_hosts",
		},
		{
			name: "negative http_groups max_hosts",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  http_groups:
    enabled: true
    max_hosts: -1
sinks:
  stdout:
    enabled: true
`,
			wantSub: "sources.http_groups.max_hosts",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestParseSIEMSinksAndHeartbeat(t *testing.T) {
	raw := []byte(`
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  syslog:
    enabled: true
    network: "tcp+tls"
    address: "qradar.internal:6514"
    format: "cef"
    tag: "cf-siem"
    tls_insecure_skip_verify: true
  splunk_hec:
    enabled: true
    endpoint: "https://splunk.internal:8088/services/collector/event"
    token: "splunk-secret"
    index: "security"
    source: "cf-edge"
    sourcetype: "cloudflare:waf"
    host: "collector-1"
    batch_size: 250
    tls_insecure_skip_verify: true
  webhook:
    enabled: true
    endpoint: "https://siem.internal/ingest"
    headers:
      X-API-Key: "key-123"
    batch_size: 100
    wrap_field: "events"
logging:
  heartbeat_interval: -1s
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if cfg.Logging.HeartbeatInterval != -1*time.Second {
		t.Errorf("HeartbeatInterval = %v, want -1s", cfg.Logging.HeartbeatInterval)
	}
	if !cfg.Sinks.Syslog.Enabled || cfg.Sinks.Syslog.Network != "tcp+tls" || cfg.Sinks.Syslog.Format != "cef" ||
		cfg.Sinks.Syslog.Tag != "cf-siem" || !cfg.Sinks.Syslog.TLSInsecureSkipVerify {
		t.Errorf("unexpected Syslog config: %+v", cfg.Sinks.Syslog)
	}
	if !cfg.Sinks.SplunkHEC.Enabled || cfg.Sinks.SplunkHEC.Token != "splunk-secret" ||
		cfg.Sinks.SplunkHEC.Index != "security" || cfg.Sinks.SplunkHEC.Source != "cf-edge" ||
		cfg.Sinks.SplunkHEC.SourceType != "cloudflare:waf" || cfg.Sinks.SplunkHEC.Host != "collector-1" ||
		cfg.Sinks.SplunkHEC.BatchSize != 250 || !cfg.Sinks.SplunkHEC.TLSInsecureSkipVerify {
		t.Errorf("unexpected SplunkHEC config: %+v", cfg.Sinks.SplunkHEC)
	}
	if !cfg.Sinks.Webhook.Enabled || cfg.Sinks.Webhook.Endpoint != "https://siem.internal/ingest" ||
		cfg.Sinks.Webhook.Headers["X-API-Key"] != "key-123" || cfg.Sinks.Webhook.BatchSize != 100 ||
		cfg.Sinks.Webhook.WrapField != "events" {
		t.Errorf("unexpected Webhook config: %+v", cfg.Sinks.Webhook)
	}
}
