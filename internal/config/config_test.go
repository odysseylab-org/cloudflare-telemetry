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
	if !cfg.Sinks.OTLP.IsRequired() || !cfg.Sinks.Loki.IsRequired() || !cfg.Sinks.Syslog.IsRequired() || !cfg.Sinks.SplunkHEC.IsRequired() || !cfg.Sinks.Webhook.IsRequired() {
		t.Errorf("remote sinks should default IsRequired() == true")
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
	if _, ok := cfg.EffectiveHealthListenAddr(); ok {
		t.Errorf("EffectiveHealthListenAddr should be disabled when neither prometheus nor health.listen_addr is set")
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
    allow_hosts: ["app.example.com"]
  http_groups:
    enabled: true
    interval: 1m
    lag: 30s
    limit: 250
    max_hosts: 25
    dimensions:
      - clientRequestHTTPHost
      - edgeResponseStatus
  tunnel_status:
    enabled: true
checkpoint:
  type: "loki"
  loki_url: "${CF_TEST_LOKI_URL}"
  loki_job: "custom-cf"
  loki_max_lookback: 72h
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
    required: false
    logs_endpoint: "http://otel:4318/v1/logs"
    service_name: "cf-collector"
logging:
  level: "debug"
  format: "text"
  output: "stderr"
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
	if cfg.Sources.FirewallEvents.MaxHosts != 30 || !reflect.DeepEqual(cfg.Sources.FirewallEvents.AllowHosts, []string{"app.example.com"}) {
		t.Errorf("FirewallEvents = %+v", cfg.Sources.FirewallEvents)
	}

	if cfg.Checkpoint.Type != "loki" || cfg.Checkpoint.LokiURL != "http://loki.internal:3100" || cfg.Checkpoint.LokiJob != "custom-cf" || cfg.Checkpoint.LokiMaxLookback != 72*time.Hour {
		t.Errorf("Checkpoint = %+v", cfg.Checkpoint)
	}

	// Custom Loki labels should preserve env=prod AND backfill default job=cloudflare.
	if cfg.Sinks.Loki.Labels["env"] != "prod" || cfg.Sinks.Loki.Labels["job"] != "cloudflare" {
		t.Errorf("Loki.Labels = %+v, want env=prod and job=cloudflare", cfg.Sinks.Loki.Labels)
	}
	if cfg.Sinks.Prometheus.ListenAddr != "127.0.0.1:9200" || cfg.Sinks.Prometheus.Path != "/custom-metrics" {
		t.Errorf("Prometheus = %+v", cfg.Sinks.Prometheus)
	}
	if addr, ok := cfg.EffectiveHealthListenAddr(); !ok || addr != "127.0.0.1:9200" {
		t.Errorf("EffectiveHealthListenAddr = (%q, %v)", addr, ok)
	}
	if cfg.Sinks.OTLP.ServiceName != "cf-collector" || cfg.Sinks.OTLP.IsRequired() {
		t.Errorf("OTLP = %+v", cfg.Sinks.OTLP)
	}
	if cfg.Logging.Level != "debug" || cfg.Logging.Format != "text" || cfg.Logging.Output != "stderr" {
		t.Errorf("Logging = %+v", cfg.Logging)
	}
}

func TestParseSafeExpansionSecretFilesAndInheritance(t *testing.T) {
	dir := t.TempDir()
	cfTokenPath := filepath.Join(dir, "cf_token")
	lokiTokenPath := filepath.Join(dir, "loki_token")
	if err := os.WriteFile(cfTokenPath, []byte("cf: #not-a-comment\n\"quoted\"-token-1234\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lokiTokenPath, []byte("loki-secret-token-9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(dir, "cf_token_link")
	if err := os.Symlink(cfTokenPath, symlinkPath); err != nil {
		t.Fatal(err)
	}

	// Ensure YAML metacharacters in env var cannot break YAML decoding.
	t.Setenv("CF_INJECT_VAL", "val: with # comment\n  nested: true")
	t.Setenv("UNSET_VAR_SHOULD_NOT_EXIST", "")

	raw := []byte(`
# Comment with ${COMPLETELY_UNSET_COMMENT_VAR} must be ignored
cloudflare:
  api_token: "${file:` + symlinkPath + `}"
  account_id: "${UNSET_ACCOUNT_ID_IGNORED_WHEN_ACCOUNT_SOURCES_DISABLED}"
sources:
  firewall_events:
    enabled: true
checkpoint:
  type: "loki"
  loki_url: "${LOKI_URL_DEFAULT:-http://loki:3100}"
sinks:
  loki:
    enabled: true
    endpoint: "http://loki:3100/loki/api/v1/push"
    tenant_id: "tenant-a"
    labels:
      job: "cf-edge"
    headers:
      Authorization: "Bearer ${file:` + lokiTokenPath + `}"
      X-Literal-Dollar: "$$literal-$UNBRACED-${CF_INJECT_VAL}"
  splunk_hec:
    enabled: false
    token: "${UNSET_SPLUNK_TOKEN_IGNORED}"
health:
  listen_addr: "127.0.0.1:9109"
`)

	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if cfg.Cloudflare.APIToken != "cf: #not-a-comment\n\"quoted\"-token-1234" {
		t.Errorf("APIToken = %q", cfg.Cloudflare.APIToken)
	}
	if cfg.Checkpoint.LokiURL != "http://loki:3100" {
		t.Errorf("LokiURL default fallback = %q", cfg.Checkpoint.LokiURL)
	}
	// Inherited from sinks.loki!
	if cfg.Checkpoint.LokiTenantID != "tenant-a" {
		t.Errorf("Checkpoint.LokiTenantID = %q, want tenant-a", cfg.Checkpoint.LokiTenantID)
	}
	if cfg.Checkpoint.LokiJob != "cf-edge" {
		t.Errorf("Checkpoint.LokiJob = %q, want cf-edge", cfg.Checkpoint.LokiJob)
	}
	if cfg.Checkpoint.LokiHeaders["Authorization"] != "Bearer loki-secret-token-9999" {
		t.Errorf("Checkpoint.LokiHeaders[Authorization] = %q", cfg.Checkpoint.LokiHeaders["Authorization"])
	}
	if got := cfg.Sinks.Loki.Headers["X-Literal-Dollar"]; got != "$literal-$UNBRACED-val: with # comment\n  nested: true" {
		t.Errorf("X-Literal-Dollar = %q", got)
	}
	if addr, ok := cfg.EffectiveHealthListenAddr(); !ok || addr != "127.0.0.1:9109" {
		t.Errorf("EffectiveHealthListenAddr = (%q, %v)", addr, ok)
	}

	// Verify secrets collected (including bare token suffix, excluding tenant_id).
	secretsJoined := strings.Join(cfg.Secrets, "\n")
	if !strings.Contains(secretsJoined, "loki-secret-token-9999") {
		t.Errorf("Secrets missing bare loki token: %v", cfg.Secrets)
	}
	if strings.Contains(secretsJoined, "tenant-a") {
		t.Errorf("Secrets must not include X-Scope-OrgID / tenant_id: %v", cfg.Secrets)
	}
}

func TestParseLokiJobMismatchWarning(t *testing.T) {
	raw := []byte(`
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
checkpoint:
  type: "loki"
  loki_url: "http://loki:3100"
  loki_job: "old-job"
sinks:
  loki:
    enabled: true
    endpoint: "http://loki:3100/loki/api/v1/push"
    labels:
      job: "new-job"
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if len(cfg.Warnings) == 0 || !strings.Contains(cfg.Warnings[0], "checkpoint.loki_job") {
		t.Fatalf("expected mismatch warning, got %v", cfg.Warnings)
	}
}

func TestLoadHealthListenAddrSkipsSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
cloudflare:
  api_token: "${file:/nonexistent/secret/file}"
sources:
  firewall_events:
    enabled: true
sinks:
  prometheus:
    enabled: true
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	addr, err := LoadHealthListenAddr(path)
	if err != nil {
		t.Fatalf("LoadHealthListenAddr error: %v", err)
	}
	if addr != ":9108" {
		t.Errorf("addr = %q, want :9108", addr)
	}

	// Standalone health.listen_addr with env default.
	path2 := filepath.Join(dir, "config2.yaml")
	content2 := `
health:
  listen_addr: "${HEALTH_ADDR:-127.0.0.1:9199}"
sinks:
  prometheus:
    enabled: false
`
	if err := os.WriteFile(path2, []byte(content2), 0o600); err != nil {
		t.Fatal(err)
	}
	addr, err = LoadHealthListenAddr(path2)
	if err != nil {
		t.Fatalf("LoadHealthListenAddr2 error: %v", err)
	}
	if addr != "127.0.0.1:9199" {
		t.Errorf("addr2 = %q, want 127.0.0.1:9199", addr)
	}

	// Disabled prometheus must not expand unset vars in sinks.prometheus.listen_addr.
	path3 := filepath.Join(dir, "config3.yaml")
	content3 := `
health:
  listen_addr: "127.0.0.1:9201"
sinks:
  prometheus:
    enabled: false
    listen_addr: "${DEFINITELY_UNSET_PROM_LISTEN_ADDR}"
`
	if err := os.WriteFile(path3, []byte(content3), 0o600); err != nil {
		t.Fatal(err)
	}
	addr, err = LoadHealthListenAddr(path3)
	if err != nil {
		t.Fatalf("LoadHealthListenAddr3 error: %v", err)
	}
	if addr != "127.0.0.1:9201" {
		t.Errorf("addr3 = %q, want 127.0.0.1:9201", addr)
	}
}

func TestSecretFileErrors(t *testing.T) {
	dir := t.TempDir()
	emptyPath := filepath.Join(dir, "empty")
	if err := os.WriteFile(emptyPath, []byte("\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wsPath := filepath.Join(dir, "whitespace")
	if err := os.WriteFile(wsPath, []byte("   \t  \r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bigPath := filepath.Join(dir, "big")
	if err := os.WriteFile(bigPath, []byte(strings.Repeat("a", maxSecretFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		path    string
		wantSub string
	}{
		{"missing", filepath.Join(dir, "nope"), "nope"},
		{"directory", dir, "not a regular file"},
		{"empty", emptyPath, "empty"},
		{"whitespace-only", wsPath, "empty"},
		{"oversized", bigPath, "exceeds"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte("cloudflare:\n  api_token: \"${file:" + tc.path + "}\"\nsources:\n  firewall_events:\n    enabled: true\nsinks:\n  stdout:\n    enabled: true\n")
			_, err := Parse(raw)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("Parse() error = %v, want substring %q", err, tc.wantSub)
			}
		})
	}

	// Whitespace-only secret file must also fail in sinks.loki.headers.
	_, err := Parse([]byte(`
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  loki:
    enabled: true
    endpoint: "http://loki:3100/loki/api/v1/push"
    headers:
      Authorization: "${file:` + wsPath + `}"
`))
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected whitespace-only secret file error in sinks.loki.headers, got %v", err)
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

func TestParseInvalidYAMLAndUnknownFields(t *testing.T) {
	if _, err := Parse([]byte(":::invalid: [yaml")); err == nil {
		t.Fatal("expected error for invalid YAML")
	}
	_, err := Parse([]byte(`
cloudflare:
  api_token: "tok"
  bogus_key: true
sources:
  firewall_events:
    enabled: true
sinks:
  stdout:
    enabled: true
`))
	if err == nil || !strings.Contains(err.Error(), "bogus_key") || !strings.Contains(err.Error(), "line 4") {
		t.Fatalf("expected KnownFields error naming bogus_key and line 4, got %v", err)
	}
	for _, srcName := range []string{"access_requests", "audit_logs"} {
		_, err := Parse([]byte(`
cloudflare:
  api_token: "tok"
  account_id: "acc-1"
sources:
  ` + srcName + `:
    enabled: true
    max_hosts: 10
sinks:
  stdout:
    enabled: true
`))
		if err == nil || !strings.Contains(err.Error(), "max_hosts") {
			t.Fatalf("expected KnownFields rejection for %s.max_hosts, got %v", srcName, err)
		}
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
			name: "unset api_token env var",
			yaml: `
cloudflare:
  api_token: "${DEFINITELY_UNSET_CF_TOKEN_VAR}"
sources:
  firewall_events:
    enabled: true
sinks:
  stdout:
    enabled: true
`,
			wantSub: "cloudflare.api_token",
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
			name: "account source without account_id",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  tunnel_status:
    enabled: true
sinks:
  stdout:
    enabled: true
`,
			wantSub: "cloudflare.account_id",
		},
		{
			name: "zone missing name",
			yaml: `
cloudflare:
  api_token: "tok"
  zones:
    - id: "z1"
      name: ""
sources:
  firewall_events:
    enabled: true
sinks:
  stdout:
    enabled: true
`,
			wantSub: "cloudflare.zones[0].name",
		},
		{
			name: "duplicate zone id",
			yaml: `
cloudflare:
  api_token: "tok"
  zones:
    - id: "z1"
      name: "a.example.com"
    - id: "z1"
      name: "b.example.com"
sources:
  firewall_events:
    enabled: true
sinks:
  stdout:
    enabled: true
`,
			wantSub: "duplicated",
		},
		{
			name: "unsupported http_groups dimension",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  http_groups:
    enabled: true
    dimensions:
      - cacheStatus
sinks:
  stdout:
    enabled: true
`,
			wantSub: "cacheStatus",
		},
		{
			name: "allow_hosts exceeds max_hosts",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
    max_hosts: 1
    allow_hosts: ["a.com", "b.com"]
sinks:
  stdout:
    enabled: true
`,
			wantSub: "allow_hosts",
		},
		{
			name: "negative interval",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
    interval: -10s
sinks:
  stdout:
    enabled: true
`,
			wantSub: "interval",
		},
		{
			name: "limit out of bounds",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
    limit: 20000
sinks:
  stdout:
    enabled: true
`,
			wantSub: "limit",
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
			name: "loki checkpoint negative max lookback",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
checkpoint:
  type: "loki"
  loki_url: "http://loki:3100"
  loki_max_lookback: -1h
sinks:
  stdout:
    enabled: true
`,
			wantSub: "checkpoint.loki_max_lookback",
		},
		{
			name: "loki sink invalid scheme",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  loki:
    enabled: true
    endpoint: "ftp://loki:3100"
`,
			wantSub: "sinks.loki.endpoint",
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
		{
			name: "invalid logging output",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  stdout:
    enabled: true
logging:
  output: "file"
`,
			wantSub: "logging.output",
		},
		{
			name: "conflicting health.listen_addr with prometheus",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  prometheus:
    enabled: true
    listen_addr: ":9108"
health:
  listen_addr: ":9109"
`,
			wantSub: "health.listen_addr",
		},
		{
			name: "malformed prometheus listen_addr missing colon",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  prometheus:
    enabled: true
    listen_addr: "9108"
`,
			wantSub: "sinks.prometheus.listen_addr",
		},
		{
			name: "malformed prometheus listen_addr empty port",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  prometheus:
    enabled: true
    listen_addr: "127.0.0.1:"
`,
			wantSub: "sinks.prometheus.listen_addr",
		},
		{
			name: "malformed prometheus listen_addr whitespace",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  prometheus:
    enabled: true
    listen_addr: "   "
`,
			wantSub: "sinks.prometheus.listen_addr",
		},
		{
			name: "malformed health listen_addr when prometheus disabled",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  stdout:
    enabled: true
health:
  listen_addr: "9109"
`,
			wantSub: "health.listen_addr",
		},
		{
			name: "malformed health listen_addr empty port",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  stdout:
    enabled: true
health:
  listen_addr: "127.0.0.1:"
`,
			wantSub: "health.listen_addr",
		},
		{
			name: "prometheus path conflicts with /healthz",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  prometheus:
    enabled: true
    path: " healthz "
`,
			wantSub: "sinks.prometheus.path",
		},
		{
			name: "prometheus path conflicts with /readyz",
			yaml: `
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  prometheus:
    enabled: true
    path: "/readyz"
`,
			wantSub: "sinks.prometheus.path",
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

func TestPrometheusPathNormalization(t *testing.T) {
	cfg, err := Parse([]byte(`
cloudflare:
  api_token: "tok"
sources:
  firewall_events:
    enabled: true
sinks:
  prometheus:
    enabled: true
    path: " custom-metrics "
`))
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if cfg.Sinks.Prometheus.Path != "/custom-metrics" {
		t.Errorf("Prometheus.Path = %q, want /custom-metrics", cfg.Sinks.Prometheus.Path)
	}
}
