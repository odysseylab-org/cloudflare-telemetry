package sinks

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

// SplunkHECSink exports normalized log events to Splunk HTTP Event Collector (HEC)
// as newline-delimited JSON batches.
type SplunkHECSink struct {
	endpoint       string
	token          string
	index          string
	source         string
	sourceType     string
	host           string
	batchSize      int
	client         *http.Client
	maxAttempts    int
	retryBaseDelay time.Duration
}

// NewSplunkHECSink creates a Splunk HEC sink honoring HTTP_PROXY/NO_PROXY and optional TLS skip-verify.
func NewSplunkHECSink(cfg config.SplunkHECSinkConfig) *SplunkHECSink {
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = defaultMaxBatchSize
	}
	source := strings.TrimSpace(cfg.Source)
	if source == "" {
		source = "cloudflare-telemetry"
	}
	sourceType := strings.TrimSpace(cfg.SourceType)
	if sourceType == "" {
		sourceType = "cloudflare:telemetry"
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			host = h
		} else {
			host = "cloudflare-telemetry"
		}
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	transport.MaxIdleConnsPerHost = 16
	transport.TLSClientConfig = &tls.Config{
		InsecureSkipVerify: cfg.TLSInsecureSkipVerify, //nolint:gosec // user-configurable for self-signed Splunk HEC certs
		MinVersion:         tls.VersionTLS12,
	}

	return &SplunkHECSink{
		endpoint:   strings.TrimSpace(cfg.Endpoint),
		token:      strings.TrimSpace(cfg.Token),
		index:      strings.TrimSpace(cfg.Index),
		source:     source,
		sourceType: sourceType,
		host:       host,
		batchSize:  batchSize,
		client: &http.Client{
			Timeout:   30 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		maxAttempts:    defaultMaxAttempts,
		retryBaseDelay: defaultRetryBaseDelay,
	}
}

// Name returns the sink identifier.
func (s *SplunkHECSink) Name() string {
	return "splunk_hec"
}

type splunkHECEvent struct {
	Time       float64        `json:"time"`
	Host       string         `json:"host,omitempty"`
	Source     string         `json:"source,omitempty"`
	SourceType string         `json:"sourcetype,omitempty"`
	Index      string         `json:"index,omitempty"`
	Event      model.LogEvent `json:"event"`
}

// WriteLogs chunks events by BatchSize and posts newline-delimited HEC JSON payloads with retry.
func (s *SplunkHECSink) WriteLogs(ctx context.Context, events []model.LogEvent) error {
	if len(events) == 0 || s.endpoint == "" {
		return nil
	}

	batchSize := s.batchSize
	if batchSize <= 0 {
		batchSize = defaultMaxBatchSize
	}

	headers := map[string]string{
		"Authorization": "Splunk " + s.token,
	}

	now := time.Now().UTC()
	for start := 0; start < len(events); start += batchSize {
		end := start + batchSize
		if end > len(events) {
			end = len(events)
		}

		var buf bytes.Buffer
		for _, ev := range events[start:end] {
			ts := ev.Timestamp
			if ts.IsZero() {
				ts = now
			}
			hec := splunkHECEvent{
				Time:       float64(ts.UTC().UnixNano()) / 1e9,
				Host:       s.host,
				Source:     s.source,
				SourceType: s.sourceType,
				Index:      s.index,
				Event:      ev,
			}
			raw, err := json.Marshal(hec)
			if err != nil {
				return fmt.Errorf("marshal splunk hec event: %w", err)
			}
			buf.Write(raw)
			buf.WriteByte('\n')
		}

		if err := postJSONWithRetry(ctx, s.client, "splunk_hec", s.endpoint, headers, buf.Bytes(), s.maxAttempts, s.retryBaseDelay); err != nil {
			// Ensure token is never leaked in returned error text.
			if s.token != "" && strings.Contains(err.Error(), s.token) {
				return fmt.Errorf("splunk_hec delivery failed (redacted)")
			}
			return err
		}
	}
	return nil
}
