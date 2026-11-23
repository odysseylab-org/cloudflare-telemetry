package config

import (
	"errors"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Cloudflare CloudflareConfig `yaml:"cloudflare"`
	Sources    SourcesConfig    `yaml:"sources"`
	Checkpoint CheckpointConfig `yaml:"checkpoint"`
	Sinks      SinksConfig      `yaml:"sinks"`
	Logging    LoggingConfig    `yaml:"logging"`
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
	FirewallEvents EventSourceConfig      `yaml:"firewall_events"`
	HTTPGroups     HTTPGroupsSourceConfig `yaml:"http_groups"`
	AccessRequests EventSourceConfig      `yaml:"access_requests"`
	AuditLogs      EventSourceConfig      `yaml:"audit_logs"`
	TunnelStatus   IntervalSourceConfig   `yaml:"tunnel_status"`
	DNSAnalytics   WindowSourceConfig     `yaml:"dns_analytics"`
	HTTP1m         WindowSourceConfig     `yaml:"http_1m"`
}

type IntervalSourceConfig struct {
	Enabled  bool          `yaml:"enabled"`
	Interval time.Duration `yaml:"interval"`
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
	Dimensions []string      `yaml:"dimensions"`
}

type CheckpointConfig struct {
	Type     string `yaml:"type"` // memory, file, loki
	FilePath string `yaml:"file_path"`
	LokiURL  string `yaml:"loki_url"`
	LokiJob  string `yaml:"loki_job"`
}

type SinksConfig struct {
	OTLP       OTLPSinkConfig       `yaml:"otlp"`
	Loki       LokiSinkConfig       `yaml:"loki"`
	Prometheus PrometheusSinkConfig `yaml:"prometheus"`
	Stdout     StdoutSinkConfig     `yaml:"stdout"`
}

type OTLPSinkConfig struct {
	Enabled         bool              `yaml:"enabled"`
	LogsEndpoint    string            `yaml:"logs_endpoint"`
	MetricsEndpoint string            `yaml:"metrics_endpoint"`
	Headers         map[string]string `yaml:"headers"`
	ServiceName     string            `yaml:"service_name"`
}

type LokiSinkConfig struct {
	Enabled  bool              `yaml:"enabled"`
	Endpoint string            `yaml:"endpoint"`
	Labels   map[string]string `yaml:"labels"`
	TenantID string            `yaml:"tenant_id"`
}

type PrometheusSinkConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"`
	Path       string `yaml:"path"`
}

type StdoutSinkConfig struct {
	Enabled bool `yaml:"enabled"`
}

type LoggingConfig struct {
	Level  string `yaml:"level"`  // debug, info, warn, error
	Format string `yaml:"format"` // json, text
}

var DefaultHTTPDimensions = []string{
	"clientRequestHTTPHost",
	"clientCountryName",
	"edgeResponseStatus",
	"originResponseStatus",
	"securityAction",
}

// Load reads a YAML config file, expands ${ENV_VAR} references, applies defaults, and validates.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	return Parse(raw)
}

// Parse unmarshals YAML bytes with environment variable expansion and defaults.
func Parse(raw []byte) (*Config, error) {
	expanded := os.ExpandEnv(string(raw))
	var cfg Config
	if err := yaml.Unmarshal([]byte(expanded), &cfg); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Cloudflare.BaseURL == "" {
		c.Cloudflare.BaseURL = "https://api.cloudflare.com/client/v4"
	}
	if c.Cloudflare.Timeout == 0 {
		c.Cloudflare.Timeout = 30 * time.Second
	}
	applyEventDefaults(&c.Sources.FirewallEvents, 2*time.Minute, 24*time.Hour, 1000)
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
	} else if _, ok := c.Sinks.Loki.Labels["job"]; !ok {
		c.Sinks.Loki.Labels["job"] = "cloudflare"
	}

	if c.Logging.Level == "" {
		c.Logging.Level = "info"
	}
	if c.Logging.Format == "" {
		c.Logging.Format = "json"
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

func (c *Config) Validate() error {
	if c.Cloudflare.APIToken == "" {
		return errors.New("cloudflare.api_token is required")
	}
	if !c.AnySourceEnabled() {
		return errors.New("at least one source must be enabled")
	}
	if !c.AnySinkEnabled() {
		return errors.New("at least one sink (otlp, loki, prometheus, or stdout) must be enabled")
	}
	switch c.Checkpoint.Type {
	case "memory":
	case "file":
		if c.Checkpoint.FilePath == "" {
			return errors.New("checkpoint.file_path is required when checkpoint.type is file")
		}
	case "loki":
		if c.Checkpoint.LokiURL == "" {
			return errors.New("checkpoint.loki_url is required when checkpoint.type is loki")
		}
	default:
		return fmt.Errorf("unsupported checkpoint.type %q (use memory, file, or loki)", c.Checkpoint.Type)
	}
	if c.Sinks.Loki.Enabled && c.Sinks.Loki.Endpoint == "" {
		return errors.New("sinks.loki.endpoint is required when sinks.loki.enabled is true")
	}
	if c.Sinks.OTLP.Enabled && c.Sinks.OTLP.LogsEndpoint == "" && c.Sinks.OTLP.MetricsEndpoint == "" {
		return errors.New("sinks.otlp requires logs_endpoint and/or metrics_endpoint when enabled")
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

func (c *Config) AnySinkEnabled() bool {
	s := c.Sinks
	return s.OTLP.Enabled || s.Loki.Enabled || s.Prometheus.Enabled || s.Stdout.Enabled
}
