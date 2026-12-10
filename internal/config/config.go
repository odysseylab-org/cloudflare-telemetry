package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/httpclient"
)

const (
	// DefaultMaxHosts bounds the number of distinct http_host values admitted per
	// metric-emitting source over the process lifetime; excess hosts fold into "_other_".
	DefaultMaxHosts = 50

	maxSecretFileBytes = 64 << 10 // 64 KiB
	maxSourceLimit     = 10000
)

var DefaultHTTPDimensions = []string{
	"clientRequestHTTPHost",
	"clientCountryName",
	"edgeResponseStatus",
	"originResponseStatus",
	"securityAction",
}

// AllowedHTTPDimensions is the canonical set of GraphQL dimensions implemented
// by the http_groups source.
var AllowedHTTPDimensions = map[string]bool{
	"clientRequestHTTPHost": true,
	"clientCountryName":     true,
	"edgeResponseStatus":    true,
	"originResponseStatus":  true,
	"securityAction":        true,
}

type Config struct {
	Cloudflare CloudflareConfig `yaml:"cloudflare"`
	Sources    SourcesConfig    `yaml:"sources"`
	Checkpoint CheckpointConfig `yaml:"checkpoint"`
	Sinks      SinksConfig      `yaml:"sinks"`
	Logging    LoggingConfig    `yaml:"logging"`
	Health     HealthConfig     `yaml:"health"`

	Secrets  []string `yaml:"-"`
	Warnings []string `yaml:"-"`
}

type HealthConfig struct {
	ListenAddr string `yaml:"listen_addr"`
}

type CloudflareConfig struct {
	APIToken  string        `yaml:"api_token"`
	AccountID string        `yaml:"account_id"`
	Zones     []ZoneConfig  `yaml:"zones"`
	BaseURL   string        `yaml:"base_url"`
	Timeout   time.Duration `yaml:"timeout"`
}

type ZoneConfig struct {
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
}

type SourcesConfig struct {
	FirewallEvents FirewallEventsSourceConfig `yaml:"firewall_events"`
	HTTPGroups     HTTPGroupsSourceConfig     `yaml:"http_groups"`
	AccessRequests EventSourceConfig          `yaml:"access_requests"`
	AuditLogs      EventSourceConfig          `yaml:"audit_logs"`
	TunnelStatus   IntervalSourceConfig       `yaml:"tunnel_status"`
	DNSAnalytics   WindowSourceConfig         `yaml:"dns_analytics"`
	HTTP1m         WindowSourceConfig         `yaml:"http_1m"`
}

type IntervalSourceConfig struct {
	Enabled  bool          `yaml:"enabled"`
	Interval time.Duration `yaml:"interval"`
}

type FirewallEventsSourceConfig struct {
	Enabled         bool          `yaml:"enabled"`
	Interval        time.Duration `yaml:"interval"`
	InitialLookback time.Duration `yaml:"initial_lookback"`
	Limit           int           `yaml:"limit"`
	MaxHosts        int           `yaml:"max_hosts"`
	AllowHosts      []string      `yaml:"allow_hosts"`
}

type EventSourceConfig struct {
	Enabled         bool          `yaml:"enabled"`
	Interval        time.Duration `yaml:"interval"`
	InitialLookback time.Duration `yaml:"initial_lookback"`
	Limit           int           `yaml:"limit"`
}

type WindowSourceConfig struct {
	Enabled  bool          `yaml:"enabled"`
	Interval time.Duration `yaml:"interval"`
	Lag      time.Duration `yaml:"lag"`
}

type HTTPGroupsSourceConfig struct {
	Enabled    bool          `yaml:"enabled"`
	Interval   time.Duration `yaml:"interval"`
	Lag        time.Duration `yaml:"lag"`
	Limit      int           `yaml:"limit"`
	MaxHosts   int           `yaml:"max_hosts"`
	AllowHosts []string      `yaml:"allow_hosts"`
	Dimensions []string      `yaml:"dimensions"`
}

type CheckpointConfig struct {
	Type            string            `yaml:"type"` // memory, file, loki
	FilePath        string            `yaml:"file_path"`
	LokiURL         string            `yaml:"loki_url"`
	LokiJob         string            `yaml:"loki_job"`
	LokiTenantID    string            `yaml:"loki_tenant_id"`
	LokiHeaders     map[string]string `yaml:"loki_headers"`
	LokiMaxLookback time.Duration     `yaml:"loki_max_lookback"`
}

type SinksConfig struct {
	OTLP       OTLPSinkConfig       `yaml:"otlp"`
	Loki       LokiSinkConfig       `yaml:"loki"`
	Prometheus PrometheusSinkConfig `yaml:"prometheus"`
	Stdout     StdoutSinkConfig     `yaml:"stdout"`
	Syslog     SyslogSinkConfig     `yaml:"syslog"`
	SplunkHEC  SplunkHECSinkConfig  `yaml:"splunk_hec"`
	Webhook    WebhookSinkConfig    `yaml:"webhook"`
}

type OTLPSinkConfig struct {
	Enabled         bool              `yaml:"enabled"`
	LogsEndpoint    string            `yaml:"logs_endpoint"`
	MetricsEndpoint string            `yaml:"metrics_endpoint"`
	Headers         map[string]string `yaml:"headers"`
	ServiceName     string            `yaml:"service_name"`
	Required        *bool             `yaml:"required"`
}

func (c OTLPSinkConfig) IsRequired() bool { return c.Required == nil || *c.Required }

type LokiSinkConfig struct {
	Enabled  bool              `yaml:"enabled"`
	Endpoint string            `yaml:"endpoint"`
	Labels   map[string]string `yaml:"labels"`
	TenantID string            `yaml:"tenant_id"`
	Headers  map[string]string `yaml:"headers"`
	Required *bool             `yaml:"required"`
}

func (c LokiSinkConfig) IsRequired() bool { return c.Required == nil || *c.Required }

type PrometheusSinkConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"`
	Path       string `yaml:"path"`
}

type StdoutSinkConfig struct {
	Enabled bool `yaml:"enabled"`
}

type SyslogSinkConfig struct {
	Enabled               bool   `yaml:"enabled"`
	Network               string `yaml:"network"` // udp, tcp, tcp+tls
	Address               string `yaml:"address"`
	Format                string `yaml:"format"` // leef, cef, json
	Tag                   string `yaml:"tag"`
	TLSInsecureSkipVerify bool   `yaml:"tls_insecure_skip_verify"`
	Required              *bool  `yaml:"required"`
}

func (c SyslogSinkConfig) IsRequired() bool { return c.Required == nil || *c.Required }

type SplunkHECSinkConfig struct {
	Enabled               bool   `yaml:"enabled"`
	Endpoint              string `yaml:"endpoint"`
	Token                 string `yaml:"token"`
	Index                 string `yaml:"index"`
	Source                string `yaml:"source"`
	SourceType            string `yaml:"sourcetype"`
	Host                  string `yaml:"host"`
	BatchSize             int    `yaml:"batch_size"`
	TLSInsecureSkipVerify bool   `yaml:"tls_insecure_skip_verify"`
	Required              *bool  `yaml:"required"`
}

func (c SplunkHECSinkConfig) IsRequired() bool { return c.Required == nil || *c.Required }

type WebhookSinkConfig struct {
	Enabled   bool              `yaml:"enabled"`
	Endpoint  string            `yaml:"endpoint"`
	Headers   map[string]string `yaml:"headers"`
	BatchSize int               `yaml:"batch_size"`
	WrapField string            `yaml:"wrap_field"`
	Required  *bool             `yaml:"required"`
}

func (c WebhookSinkConfig) IsRequired() bool { return c.Required == nil || *c.Required }

type LoggingConfig struct {
	Level             string        `yaml:"level"`              // debug, info, warn, error
	Format            string        `yaml:"format"`             // json, text
	Output            string        `yaml:"output"`             // "", stdout, stderr
	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"` // negative disables; 0 defaults to 5m
}

// Load reads a YAML config file, strictly decodes it, applies defaults, expands
// active string placeholders (${VAR}, ${VAR:-default}, $$, ${file:/path}), and validates.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	return Parse(raw)
}

// Parse strictly decodes YAML bytes, applies defaults, expands active string
// fields, collects secrets for redaction, and validates the configuration.
func Parse(raw []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}

	// Track explicit job settings before defaults so we can detect mismatches accurately.
	_, lokiJobExplicit := cfg.Sinks.Loki.Labels["job"]
	ckptJobExplicit := cfg.Checkpoint.LokiJob != ""

	var fileSecrets []string
	// Expand checkpoint.type first if present so Loki inheritance knows the resolved type.
	if cfg.Checkpoint.Type != "" {
		val, err := expandString("checkpoint.type", cfg.Checkpoint.Type, true, &fileSecrets)
		if err != nil {
			return nil, err
		}
		cfg.Checkpoint.Type = val
	}

	cfg.applyDefaults(lokiJobExplicit)

	if err := cfg.expandActiveFields(&fileSecrets); err != nil {
		return nil, err
	}

	if cfg.Checkpoint.Type == "loki" && cfg.Sinks.Loki.Enabled && lokiJobExplicit && ckptJobExplicit {
		if cfg.Checkpoint.LokiJob != cfg.Sinks.Loki.Labels["job"] {
			cfg.Warnings = append(cfg.Warnings, fmt.Sprintf(
				"checkpoint.loki_job (%q) differs from sinks.loki.labels.job (%q)",
				cfg.Checkpoint.LokiJob, cfg.Sinks.Loki.Labels["job"],
			))
		}
	}

	cfg.collectSecrets(fileSecrets)

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults(lokiJobExplicit bool) {
	if c.Cloudflare.BaseURL == "" {
		c.Cloudflare.BaseURL = "https://api.cloudflare.com/client/v4"
	}
	if c.Cloudflare.Timeout == 0 {
		c.Cloudflare.Timeout = 30 * time.Second
	}
	if c.Sources.FirewallEvents.Interval == 0 {
		c.Sources.FirewallEvents.Interval = 2 * time.Minute
	}
	if c.Sources.FirewallEvents.InitialLookback == 0 {
		c.Sources.FirewallEvents.InitialLookback = 24 * time.Hour
	}
	if c.Sources.FirewallEvents.Limit == 0 {
		c.Sources.FirewallEvents.Limit = 1000
	}
	if c.Sources.FirewallEvents.MaxHosts == 0 {
		c.Sources.FirewallEvents.MaxHosts = DefaultMaxHosts
	}
	applyEventDefaults(&c.Sources.AccessRequests, 2*time.Minute, 24*time.Hour, 500)
	applyEventDefaults(&c.Sources.AuditLogs, 5*time.Minute, 24*time.Hour, 200)

	if c.Sources.HTTPGroups.Interval == 0 {
		c.Sources.HTTPGroups.Interval = 2 * time.Minute
	}
	if c.Sources.HTTPGroups.Lag == 0 {
		c.Sources.HTTPGroups.Lag = 2 * time.Minute
	}
	if c.Sources.HTTPGroups.Limit == 0 {
		c.Sources.HTTPGroups.Limit = 1000
	}
	if c.Sources.HTTPGroups.MaxHosts == 0 {
		c.Sources.HTTPGroups.MaxHosts = DefaultMaxHosts
	}
	if len(c.Sources.HTTPGroups.Dimensions) == 0 {
		c.Sources.HTTPGroups.Dimensions = append([]string(nil), DefaultHTTPDimensions...)
	}

	if c.Sources.TunnelStatus.Interval == 0 {
		c.Sources.TunnelStatus.Interval = 60 * time.Second
	}
	if c.Sources.DNSAnalytics.Interval == 0 {
		c.Sources.DNSAnalytics.Interval = 5 * time.Minute
	}
	if c.Sources.DNSAnalytics.Lag == 0 {
		c.Sources.DNSAnalytics.Lag = 2 * time.Minute
	}
	if c.Sources.HTTP1m.Interval == 0 {
		c.Sources.HTTP1m.Interval = 2 * time.Minute
	}
	if c.Sources.HTTP1m.Lag == 0 {
		c.Sources.HTTP1m.Lag = 2 * time.Minute
	}

	if c.Checkpoint.Type == "" {
		c.Checkpoint.Type = "memory"
	}

	// Inherit omitted Loki checkpoint settings from enabled Loki sink before applying fallbacks.
	if c.Checkpoint.Type == "loki" && c.Sinks.Loki.Enabled {
		if c.Checkpoint.LokiTenantID == "" && c.Sinks.Loki.TenantID != "" {
			c.Checkpoint.LokiTenantID = c.Sinks.Loki.TenantID
		}
		if len(c.Checkpoint.LokiHeaders) == 0 && len(c.Sinks.Loki.Headers) > 0 {
			c.Checkpoint.LokiHeaders = cloneStringMap(c.Sinks.Loki.Headers)
		}
		if c.Checkpoint.LokiJob == "" && lokiJobExplicit && c.Sinks.Loki.Labels["job"] != "" {
			c.Checkpoint.LokiJob = c.Sinks.Loki.Labels["job"]
		}
	}
	if c.Checkpoint.LokiJob == "" {
		c.Checkpoint.LokiJob = "cloudflare"
	}

	if c.Sinks.OTLP.ServiceName == "" {
		c.Sinks.OTLP.ServiceName = "cloudflare-telemetry"
	}
	if c.Sinks.Prometheus.ListenAddr == "" {
		c.Sinks.Prometheus.ListenAddr = ":9108"
	}
	if c.Sinks.Prometheus.Path == "" {
		c.Sinks.Prometheus.Path = "/metrics"
	}
	if c.Sinks.Loki.Labels == nil {
		c.Sinks.Loki.Labels = map[string]string{"job": "cloudflare"}
	} else if !lokiJobExplicit {
		c.Sinks.Loki.Labels["job"] = "cloudflare"
	}

	if c.Sinks.Syslog.Network == "" {
		c.Sinks.Syslog.Network = "tcp"
	}
	if c.Sinks.Syslog.Format == "" {
		c.Sinks.Syslog.Format = "leef"
	}
	if c.Sinks.Syslog.Tag == "" {
		c.Sinks.Syslog.Tag = "cloudflare-telemetry"
	}

	if c.Sinks.SplunkHEC.Source == "" {
		c.Sinks.SplunkHEC.Source = "cloudflare-telemetry"
	}
	if c.Sinks.SplunkHEC.SourceType == "" {
		c.Sinks.SplunkHEC.SourceType = "cloudflare:telemetry"
	}
	if c.Sinks.SplunkHEC.BatchSize == 0 {
		c.Sinks.SplunkHEC.BatchSize = 500
	}

	if c.Sinks.Webhook.BatchSize == 0 {
		c.Sinks.Webhook.BatchSize = 500
	}

	if c.Logging.Level == "" {
		c.Logging.Level = "info"
	}
	if c.Logging.Format == "" {
		c.Logging.Format = "json"
	}
	if c.Logging.HeartbeatInterval == 0 {
		c.Logging.HeartbeatInterval = 5 * time.Minute
	}
}

func applyEventDefaults(s *EventSourceConfig, interval, lookback time.Duration, limit int) {
	if s.Interval == 0 {
		s.Interval = interval
	}
	if s.InitialLookback == 0 {
		s.InitialLookback = lookback
	}
	if s.Limit == 0 {
		s.Limit = limit
	}
}

func (c *Config) expandActiveFields(fileSecrets *[]string) error {
	exp := func(field string, ptr *string) error {
		val, err := expandString(field, *ptr, true, fileSecrets)
		if err != nil {
			return err
		}
		*ptr = val
		return nil
	}
	expSlice := func(field string, slice []string) error {
		for i := range slice {
			val, err := expandString(fmt.Sprintf("%s[%d]", field, i), slice[i], true, fileSecrets)
			if err != nil {
				return err
			}
			slice[i] = val
		}
		return nil
	}
	expMap := func(field string, m map[string]string) error {
		for k, v := range m {
			val, err := expandString(fmt.Sprintf("%s.%s", field, k), v, true, fileSecrets)
			if err != nil {
				return err
			}
			m[k] = val
		}
		return nil
	}

	if err := exp("cloudflare.api_token", &c.Cloudflare.APIToken); err != nil {
		return err
	}
	if err := exp("cloudflare.base_url", &c.Cloudflare.BaseURL); err != nil {
		return err
	}
	if c.AnyAccountSourceEnabled() {
		if err := exp("cloudflare.account_id", &c.Cloudflare.AccountID); err != nil {
			return err
		}
	}
	for i := range c.Cloudflare.Zones {
		if err := exp(fmt.Sprintf("cloudflare.zones[%d].id", i), &c.Cloudflare.Zones[i].ID); err != nil {
			return err
		}
		if err := exp(fmt.Sprintf("cloudflare.zones[%d].name", i), &c.Cloudflare.Zones[i].Name); err != nil {
			return err
		}
	}

	if c.Sources.FirewallEvents.Enabled {
		if err := expSlice("sources.firewall_events.allow_hosts", c.Sources.FirewallEvents.AllowHosts); err != nil {
			return err
		}
	}
	if c.Sources.HTTPGroups.Enabled {
		if err := expSlice("sources.http_groups.allow_hosts", c.Sources.HTTPGroups.AllowHosts); err != nil {
			return err
		}
		if err := expSlice("sources.http_groups.dimensions", c.Sources.HTTPGroups.Dimensions); err != nil {
			return err
		}
	}

	switch c.Checkpoint.Type {
	case "file":
		if err := exp("checkpoint.file_path", &c.Checkpoint.FilePath); err != nil {
			return err
		}
	case "loki":
		if err := exp("checkpoint.loki_url", &c.Checkpoint.LokiURL); err != nil {
			return err
		}
		if err := exp("checkpoint.loki_job", &c.Checkpoint.LokiJob); err != nil {
			return err
		}
		if err := exp("checkpoint.loki_tenant_id", &c.Checkpoint.LokiTenantID); err != nil {
			return err
		}
		if err := expMap("checkpoint.loki_headers", c.Checkpoint.LokiHeaders); err != nil {
			return err
		}
	}

	if c.Sinks.OTLP.Enabled {
		if err := exp("sinks.otlp.logs_endpoint", &c.Sinks.OTLP.LogsEndpoint); err != nil {
			return err
		}
		if err := exp("sinks.otlp.metrics_endpoint", &c.Sinks.OTLP.MetricsEndpoint); err != nil {
			return err
		}
		if err := exp("sinks.otlp.service_name", &c.Sinks.OTLP.ServiceName); err != nil {
			return err
		}
		if err := expMap("sinks.otlp.headers", c.Sinks.OTLP.Headers); err != nil {
			return err
		}
	}
	if c.Sinks.Loki.Enabled {
		if err := exp("sinks.loki.endpoint", &c.Sinks.Loki.Endpoint); err != nil {
			return err
		}
		if err := exp("sinks.loki.tenant_id", &c.Sinks.Loki.TenantID); err != nil {
			return err
		}
		if err := expMap("sinks.loki.labels", c.Sinks.Loki.Labels); err != nil {
			return err
		}
		if err := expMap("sinks.loki.headers", c.Sinks.Loki.Headers); err != nil {
			return err
		}
	}
	if c.Sinks.Prometheus.Enabled {
		if err := exp("sinks.prometheus.listen_addr", &c.Sinks.Prometheus.ListenAddr); err != nil {
			return err
		}
		if err := exp("sinks.prometheus.path", &c.Sinks.Prometheus.Path); err != nil {
			return err
		}
	}
	if c.Sinks.Syslog.Enabled {
		if err := exp("sinks.syslog.network", &c.Sinks.Syslog.Network); err != nil {
			return err
		}
		if err := exp("sinks.syslog.address", &c.Sinks.Syslog.Address); err != nil {
			return err
		}
		if err := exp("sinks.syslog.format", &c.Sinks.Syslog.Format); err != nil {
			return err
		}
		if err := exp("sinks.syslog.tag", &c.Sinks.Syslog.Tag); err != nil {
			return err
		}
	}
	if c.Sinks.SplunkHEC.Enabled {
		if err := exp("sinks.splunk_hec.endpoint", &c.Sinks.SplunkHEC.Endpoint); err != nil {
			return err
		}
		if err := exp("sinks.splunk_hec.token", &c.Sinks.SplunkHEC.Token); err != nil {
			return err
		}
		if err := exp("sinks.splunk_hec.index", &c.Sinks.SplunkHEC.Index); err != nil {
			return err
		}
		if err := exp("sinks.splunk_hec.source", &c.Sinks.SplunkHEC.Source); err != nil {
			return err
		}
		if err := exp("sinks.splunk_hec.sourcetype", &c.Sinks.SplunkHEC.SourceType); err != nil {
			return err
		}
		if err := exp("sinks.splunk_hec.host", &c.Sinks.SplunkHEC.Host); err != nil {
			return err
		}
	}
	if c.Sinks.Webhook.Enabled {
		if err := exp("sinks.webhook.endpoint", &c.Sinks.Webhook.Endpoint); err != nil {
			return err
		}
		if err := exp("sinks.webhook.wrap_field", &c.Sinks.Webhook.WrapField); err != nil {
			return err
		}
		if err := expMap("sinks.webhook.headers", c.Sinks.Webhook.Headers); err != nil {
			return err
		}
	}

	if err := exp("logging.level", &c.Logging.Level); err != nil {
		return err
	}
	if err := exp("logging.format", &c.Logging.Format); err != nil {
		return err
	}
	if err := exp("logging.output", &c.Logging.Output); err != nil {
		return err
	}
	if err := exp("health.listen_addr", &c.Health.ListenAddr); err != nil {
		return err
	}
	return nil
}

func expandString(field, in string, allowFile bool, fileSecrets *[]string) (string, error) {
	if !strings.ContainsRune(in, '$') {
		return in, nil
	}
	var b strings.Builder
	b.Grow(len(in))
	for i := 0; i < len(in); {
		if in[i] != '$' {
			b.WriteByte(in[i])
			i++
			continue
		}
		if i+1 < len(in) && in[i+1] == '$' {
			b.WriteByte('$')
			i += 2
			continue
		}
		if i+1 < len(in) && in[i+1] == '{' {
			end := strings.IndexByte(in[i+2:], '}')
			if end < 0 {
				return "", fmt.Errorf("%s: unclosed placeholder", field)
			}
			expr := in[i+2 : i+2+end]
			i = i + 2 + end + 1

			if strings.HasPrefix(expr, "file:") {
				if !allowFile {
					return "", fmt.Errorf("%s: ${file:...} is not supported in this context", field)
				}
				secretPath := expr[len("file:"):]
				val, err := readSecretFile(field, secretPath)
				if err != nil {
					return "", err
				}
				if fileSecrets != nil {
					*fileSecrets = append(*fileSecrets, val)
				}
				b.WriteString(val)
				continue
			}

			if idx := strings.Index(expr, ":-"); idx >= 0 {
				varName := expr[:idx]
				defVal := expr[idx+2:]
				if varName == "" {
					return "", fmt.Errorf("%s: empty environment variable name in placeholder", field)
				}
				if val, ok := os.LookupEnv(varName); ok && val != "" {
					b.WriteString(val)
				} else {
					b.WriteString(defVal)
				}
				continue
			}

			if expr == "" {
				return "", fmt.Errorf("%s: empty environment variable name in placeholder", field)
			}
			val, ok := os.LookupEnv(expr)
			if !ok || val == "" {
				return "", fmt.Errorf("%s: environment variable %s is unset or empty", field, expr)
			}
			b.WriteString(val)
			continue
		}
		// Leave unbraced $VAR or trailing $ verbatim.
		b.WriteByte('$')
		i++
	}
	return b.String(), nil
}

func readSecretFile(field, path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("%s: empty secret file path", field)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s: stat secret file %q: %w", field, path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s: secret file %q is not a regular file", field, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("%s: open secret file %q: %w", field, path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("%s: read secret file %q: %w", field, path, err)
	}
	if len(data) > maxSecretFileBytes {
		return "", fmt.Errorf("%s: secret file %q exceeds %d byte limit", field, path, maxSecretFileBytes)
	}
	trimmed := strings.TrimRight(string(data), "\r\n")
	if strings.TrimSpace(trimmed) == "" {
		return "", fmt.Errorf("%s: secret file %q is empty", field, path)
	}
	return trimmed, nil
}

func (c *Config) collectSecrets(fileSecrets []string) {
	seen := make(map[string]struct{})
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			c.Secrets = append(c.Secrets, s)
		}
		parts := strings.Fields(s)
		if len(parts) == 2 && (strings.EqualFold(parts[0], "Bearer") || strings.EqualFold(parts[0], "Splunk")) {
			if _, ok := seen[parts[1]]; !ok {
				seen[parts[1]] = struct{}{}
				c.Secrets = append(c.Secrets, parts[1])
			}
		}
	}
	addHeaders := func(headers map[string]string) {
		for k, v := range headers {
			if httpclient.IsGlobalSecretHeaderName(k) {
				add(v)
			}
		}
	}

	add(c.Cloudflare.APIToken)
	if c.Sinks.SplunkHEC.Enabled {
		add(c.Sinks.SplunkHEC.Token)
	}
	if c.Sinks.OTLP.Enabled {
		addHeaders(c.Sinks.OTLP.Headers)
	}
	if c.Sinks.Loki.Enabled {
		addHeaders(c.Sinks.Loki.Headers)
	}
	if c.Sinks.Webhook.Enabled {
		addHeaders(c.Sinks.Webhook.Headers)
	}
	if c.Checkpoint.Type == "loki" {
		addHeaders(c.Checkpoint.LokiHeaders)
	}
	for _, fs := range fileSecrets {
		add(fs)
	}
}

func (c *Config) Validate() error {
	if strings.TrimSpace(c.Cloudflare.APIToken) == "" {
		return errors.New("cloudflare.api_token is required")
	}
	if err := validateHTTPURL("cloudflare.base_url", c.Cloudflare.BaseURL); err != nil {
		return err
	}
	if c.Cloudflare.Timeout <= 0 {
		return errors.New("cloudflare.timeout must be > 0")
	}
	if !c.AnySourceEnabled() {
		return errors.New("at least one source must be enabled")
	}
	if !c.AnySinkEnabled() {
		return errors.New("at least one sink (otlp, loki, prometheus, stdout, syslog, splunk_hec, or webhook) must be enabled")
	}
	if c.AnyAccountSourceEnabled() && strings.TrimSpace(c.Cloudflare.AccountID) == "" {
		return errors.New("cloudflare.account_id is required when an account-scoped source (access_requests, audit_logs, or tunnel_status) is enabled")
	}
	if len(c.Cloudflare.Zones) > 0 {
		seenIDs := make(map[string]struct{}, len(c.Cloudflare.Zones))
		seenNames := make(map[string]struct{}, len(c.Cloudflare.Zones))
		for i, z := range c.Cloudflare.Zones {
			id := strings.TrimSpace(z.ID)
			name := strings.TrimSpace(z.Name)
			if id == "" {
				return fmt.Errorf("cloudflare.zones[%d].id must be non-empty", i)
			}
			if name == "" {
				return fmt.Errorf("cloudflare.zones[%d].name must be non-empty", i)
			}
			if _, dup := seenIDs[id]; dup {
				return fmt.Errorf("cloudflare.zones[%d].id %q is duplicated", i, id)
			}
			seenIDs[id] = struct{}{}
			lowerName := strings.ToLower(name)
			if _, dup := seenNames[lowerName]; dup {
				return fmt.Errorf("cloudflare.zones[%d].name %q is duplicated", i, name)
			}
			seenNames[lowerName] = struct{}{}
		}
	}

	if c.Sources.FirewallEvents.MaxHosts <= 0 {
		return errors.New("sources.firewall_events.max_hosts must be > 0")
	}
	if c.Sources.HTTPGroups.MaxHosts <= 0 {
		return errors.New("sources.http_groups.max_hosts must be > 0")
	}

	if c.Sources.FirewallEvents.Enabled {
		fw := c.Sources.FirewallEvents
		if fw.Interval <= 0 {
			return errors.New("sources.firewall_events.interval must be > 0")
		}
		if fw.InitialLookback <= 0 {
			return errors.New("sources.firewall_events.initial_lookback must be > 0")
		}
		if fw.Limit < 1 || fw.Limit > maxSourceLimit {
			return fmt.Errorf("sources.firewall_events.limit must be between 1 and %d", maxSourceLimit)
		}
		if len(fw.AllowHosts) > fw.MaxHosts {
			return fmt.Errorf("sources.firewall_events.allow_hosts length (%d) exceeds max_hosts (%d)", len(fw.AllowHosts), fw.MaxHosts)
		}
	}
	if c.Sources.HTTPGroups.Enabled {
		hg := c.Sources.HTTPGroups
		if hg.Interval <= 0 {
			return errors.New("sources.http_groups.interval must be > 0")
		}
		if hg.Lag <= 0 {
			return errors.New("sources.http_groups.lag must be > 0")
		}
		if hg.Limit < 1 || hg.Limit > maxSourceLimit {
			return fmt.Errorf("sources.http_groups.limit must be between 1 and %d", maxSourceLimit)
		}
		if len(hg.AllowHosts) > hg.MaxHosts {
			return fmt.Errorf("sources.http_groups.allow_hosts length (%d) exceeds max_hosts (%d)", len(hg.AllowHosts), hg.MaxHosts)
		}
		for _, dim := range hg.Dimensions {
			if !AllowedHTTPDimensions[dim] {
				return fmt.Errorf("unsupported sources.http_groups.dimensions entry %q", dim)
			}
		}
	}
	if c.Sources.AccessRequests.Enabled {
		ar := c.Sources.AccessRequests
		if ar.Interval <= 0 {
			return errors.New("sources.access_requests.interval must be > 0")
		}
		if ar.InitialLookback <= 0 {
			return errors.New("sources.access_requests.initial_lookback must be > 0")
		}
		if ar.Limit < 1 || ar.Limit > maxSourceLimit {
			return fmt.Errorf("sources.access_requests.limit must be between 1 and %d", maxSourceLimit)
		}
	}
	if c.Sources.AuditLogs.Enabled {
		al := c.Sources.AuditLogs
		if al.Interval <= 0 {
			return errors.New("sources.audit_logs.interval must be > 0")
		}
		if al.InitialLookback <= 0 {
			return errors.New("sources.audit_logs.initial_lookback must be > 0")
		}
		if al.Limit < 1 || al.Limit > maxSourceLimit {
			return fmt.Errorf("sources.audit_logs.limit must be between 1 and %d", maxSourceLimit)
		}
	}
	if c.Sources.TunnelStatus.Enabled {
		if c.Sources.TunnelStatus.Interval <= 0 {
			return errors.New("sources.tunnel_status.interval must be > 0")
		}
	}
	if c.Sources.DNSAnalytics.Enabled {
		if c.Sources.DNSAnalytics.Interval <= 0 {
			return errors.New("sources.dns_analytics.interval must be > 0")
		}
		if c.Sources.DNSAnalytics.Lag <= 0 {
			return errors.New("sources.dns_analytics.lag must be > 0")
		}
	}
	if c.Sources.HTTP1m.Enabled {
		if c.Sources.HTTP1m.Interval <= 0 {
			return errors.New("sources.http_1m.interval must be > 0")
		}
		if c.Sources.HTTP1m.Lag <= 0 {
			return errors.New("sources.http_1m.lag must be > 0")
		}
	}

	switch c.Checkpoint.Type {
	case "memory":
	case "file":
		if strings.TrimSpace(c.Checkpoint.FilePath) == "" {
			return errors.New("checkpoint.file_path is required when checkpoint.type is file")
		}
	case "loki":
		if strings.TrimSpace(c.Checkpoint.LokiURL) == "" {
			return errors.New("checkpoint.loki_url is required when checkpoint.type is loki")
		}
		if err := validateHTTPURL("checkpoint.loki_url", c.Checkpoint.LokiURL); err != nil {
			return err
		}
		if c.Checkpoint.LokiMaxLookback < 0 {
			return errors.New("checkpoint.loki_max_lookback must be >= 0")
		}
	default:
		return fmt.Errorf("unsupported checkpoint.type %q (use memory, file, or loki)", c.Checkpoint.Type)
	}

	if c.Sinks.Loki.Enabled {
		if strings.TrimSpace(c.Sinks.Loki.Endpoint) == "" {
			return errors.New("sinks.loki.endpoint is required when sinks.loki.enabled is true")
		}
		if err := validateHTTPURL("sinks.loki.endpoint", c.Sinks.Loki.Endpoint); err != nil {
			return err
		}
	}
	if c.Sinks.OTLP.Enabled {
		if c.Sinks.OTLP.LogsEndpoint == "" && c.Sinks.OTLP.MetricsEndpoint == "" {
			return errors.New("sinks.otlp requires logs_endpoint and/or metrics_endpoint when enabled")
		}
		if c.Sinks.OTLP.LogsEndpoint != "" {
			if err := validateHTTPURL("sinks.otlp.logs_endpoint", c.Sinks.OTLP.LogsEndpoint); err != nil {
				return err
			}
		}
		if c.Sinks.OTLP.MetricsEndpoint != "" {
			if err := validateHTTPURL("sinks.otlp.metrics_endpoint", c.Sinks.OTLP.MetricsEndpoint); err != nil {
				return err
			}
		}
	}
	if c.Sinks.Syslog.Enabled {
		if strings.TrimSpace(c.Sinks.Syslog.Address) == "" {
			return errors.New("sinks.syslog.address is required when sinks.syslog.enabled is true")
		}
		switch c.Sinks.Syslog.Network {
		case "udp", "tcp", "tcp+tls":
		default:
			return fmt.Errorf("unsupported sinks.syslog.network %q (use udp, tcp, or tcp+tls)", c.Sinks.Syslog.Network)
		}
		switch c.Sinks.Syslog.Format {
		case "leef", "cef", "json":
		default:
			return fmt.Errorf("unsupported sinks.syslog.format %q (use leef, cef, or json)", c.Sinks.Syslog.Format)
		}
	}
	if c.Sinks.SplunkHEC.Enabled {
		if strings.TrimSpace(c.Sinks.SplunkHEC.Endpoint) == "" {
			return errors.New("sinks.splunk_hec.endpoint is required when sinks.splunk_hec.enabled is true")
		}
		if err := validateHTTPURL("sinks.splunk_hec.endpoint", c.Sinks.SplunkHEC.Endpoint); err != nil {
			return err
		}
		if strings.TrimSpace(c.Sinks.SplunkHEC.Token) == "" {
			return errors.New("sinks.splunk_hec.token is required when sinks.splunk_hec.enabled is true")
		}
		if c.Sinks.SplunkHEC.BatchSize <= 0 {
			return errors.New("sinks.splunk_hec.batch_size must be > 0")
		}
	}
	if c.Sinks.Webhook.Enabled {
		if strings.TrimSpace(c.Sinks.Webhook.Endpoint) == "" {
			return errors.New("sinks.webhook.endpoint is required when sinks.webhook.enabled is true")
		}
		if err := validateHTTPURL("sinks.webhook.endpoint", c.Sinks.Webhook.Endpoint); err != nil {
			return err
		}
		if c.Sinks.Webhook.BatchSize <= 0 {
			return errors.New("sinks.webhook.batch_size must be > 0")
		}
	}

	switch strings.ToLower(strings.TrimSpace(c.Logging.Output)) {
	case "", "stdout", "stderr":
	default:
		return fmt.Errorf("unsupported logging.output %q (use stdout, stderr, or empty)", c.Logging.Output)
	}

	if c.Sinks.Prometheus.Enabled {
		if err := validateListenAddr("sinks.prometheus.listen_addr", c.Sinks.Prometheus.ListenAddr); err != nil {
			return err
		}
		p := strings.TrimSpace(c.Sinks.Prometheus.Path)
		if p == "" {
			p = "/metrics"
		} else if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if p == "/healthz" || p == "/readyz" {
			return fmt.Errorf("sinks.prometheus.path %q conflicts with reserved health endpoint", p)
		}
		c.Sinks.Prometheus.Path = p
	} else if strings.TrimSpace(c.Health.ListenAddr) != "" {
		if err := validateListenAddr("health.listen_addr", c.Health.ListenAddr); err != nil {
			return err
		}
	}

	// Explicitly permit logging.heartbeat_interval < 0 as the disable sentinel.
	if c.Sinks.Prometheus.Enabled && strings.TrimSpace(c.Health.ListenAddr) != "" &&
		strings.TrimSpace(c.Health.ListenAddr) != strings.TrimSpace(c.Sinks.Prometheus.ListenAddr) {
		return fmt.Errorf("health.listen_addr (%q) conflicts with sinks.prometheus.listen_addr (%q)", c.Health.ListenAddr, c.Sinks.Prometheus.ListenAddr)
	}
	return nil
}

func validateListenAddr(field, addr string) error {
	trimmed := strings.TrimSpace(addr)
	_, port, err := net.SplitHostPort(trimmed)
	if err != nil || port == "" {
		return fmt.Errorf("%s %q must be a valid host:port listen address", field, addr)
	}
	return nil
}

func validateHTTPURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be a valid http or https URL", field)
	}
	return nil
}

func (c *Config) AnySourceEnabled() bool {
	s := c.Sources
	return s.FirewallEvents.Enabled ||
		s.HTTPGroups.Enabled ||
		s.AccessRequests.Enabled ||
		s.AuditLogs.Enabled ||
		s.TunnelStatus.Enabled ||
		s.DNSAnalytics.Enabled ||
		s.HTTP1m.Enabled
}

func (c *Config) AnyAccountSourceEnabled() bool {
	s := c.Sources
	return s.AccessRequests.Enabled || s.AuditLogs.Enabled || s.TunnelStatus.Enabled
}

func (c *Config) AnyZoneSourceEnabled() bool {
	s := c.Sources
	return s.FirewallEvents.Enabled || s.HTTPGroups.Enabled || s.DNSAnalytics.Enabled || s.HTTP1m.Enabled
}

func (c *Config) AnySinkEnabled() bool {
	s := c.Sinks
	return s.OTLP.Enabled ||
		s.Loki.Enabled ||
		s.Prometheus.Enabled ||
		s.Stdout.Enabled ||
		s.Syslog.Enabled ||
		s.SplunkHEC.Enabled ||
		s.Webhook.Enabled
}

// EffectiveHealthListenAddr returns the active HTTP health listener address and
// whether an HTTP health listener is enabled.
func (c *Config) EffectiveHealthListenAddr() (string, bool) {
	if c.Sinks.Prometheus.Enabled {
		addr := strings.TrimSpace(c.Sinks.Prometheus.ListenAddr)
		if addr == "" {
			addr = ":9108"
		}
		return addr, true
	}
	if addr := strings.TrimSpace(c.Health.ListenAddr); addr != "" {
		return addr, true
	}
	return "", false
}

// LoadHealthListenAddr extracts only health.listen_addr and sinks.prometheus.{enabled,listen_addr}
// from a YAML config file for the -healthcheck CLI without reading secret files or
// validating Cloudflare credentials.
func LoadHealthListenAddr(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read config %s: %w", path, err)
	}
	var minimal struct {
		Health struct {
			ListenAddr string `yaml:"listen_addr"`
		} `yaml:"health"`
		Sinks struct {
			Prometheus struct {
				Enabled    bool   `yaml:"enabled"`
				ListenAddr string `yaml:"listen_addr"`
			} `yaml:"prometheus"`
		} `yaml:"sinks"`
	}
	if err := yaml.Unmarshal(raw, &minimal); err != nil {
		return "", fmt.Errorf("parse health listen_addr from %s: %w", path, err)
	}
	if minimal.Health.ListenAddr != "" {
		val, err := expandString("health.listen_addr", minimal.Health.ListenAddr, false, nil)
		if err != nil {
			return "", err
		}
		minimal.Health.ListenAddr = strings.TrimSpace(val)
	}
	if minimal.Sinks.Prometheus.Enabled {
		if minimal.Sinks.Prometheus.ListenAddr != "" {
			val, err := expandString("sinks.prometheus.listen_addr", minimal.Sinks.Prometheus.ListenAddr, false, nil)
			if err != nil {
				return "", err
			}
			minimal.Sinks.Prometheus.ListenAddr = strings.TrimSpace(val)
		}
		addr := minimal.Sinks.Prometheus.ListenAddr
		if addr == "" {
			addr = ":9108"
		}
		if minimal.Health.ListenAddr != "" && minimal.Health.ListenAddr != addr {
			return "", fmt.Errorf("health.listen_addr (%q) conflicts with sinks.prometheus.listen_addr (%q)", minimal.Health.ListenAddr, addr)
		}
		return addr, nil
	}
	return minimal.Health.ListenAddr, nil
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
