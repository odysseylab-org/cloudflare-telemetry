package sinks

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

// WebhookSink exports normalized log events as JSON batches to any generic HTTP endpoint
// (e.g., Cribl, Microsoft Sentinel custom DCR, Fluent Bit HTTP input, or custom SIEM webhooks).
type WebhookSink struct {
	endpoint       string
	headers        map[string]string
	batchSize      int
	wrapField      string
	client         *http.Client
	maxAttempts    int
	retryBaseDelay time.Duration
}

// NewWebhookSink creates a generic HTTP JSON webhook sink honoring HTTP_PROXY/NO_PROXY.
func NewWebhookSink(cfg config.WebhookSinkConfig) *WebhookSink {
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = defaultMaxBatchSize
	}
	headers := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		headers[k] = v
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	transport.MaxIdleConnsPerHost = 16
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}

	return &WebhookSink{
		endpoint:  strings.TrimSpace(cfg.Endpoint),
		headers:   headers,
		batchSize: batchSize,
		wrapField: strings.TrimSpace(cfg.WrapField),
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
func (s *WebhookSink) Name() string {
	return "webhook"
}

// WriteLogs chunks events by BatchSize and posts JSON payloads with transient 429/5xx retry.
func (s *WebhookSink) WriteLogs(ctx context.Context, events []model.LogEvent) error {
	if len(events) == 0 || s.endpoint == "" {
		return nil
	}

	batchSize := s.batchSize
	if batchSize <= 0 {
		batchSize = defaultMaxBatchSize
	}

	for start := 0; start < len(events); start += batchSize {
		end := start + batchSize
		if end > len(events) {
			end = len(events)
		}
		chunk := events[start:end]

		var payload any = chunk
		if s.wrapField != "" {
			payload = map[string]any{s.wrapField: chunk}
		}

		body, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("marshal webhook payload: %w", err)
		}

		if err := postJSONWithRetry(ctx, s.client, "webhook", s.endpoint, s.headers, body, s.maxAttempts, s.retryBaseDelay); err != nil {
			return err
		}
	}
	return nil
}
