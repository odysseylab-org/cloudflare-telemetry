package sinks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/httpclient"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

// WebhookSink exports normalized log events as JSON batches to any generic HTTP endpoint
// (e.g., Cribl, Microsoft Sentinel custom DCR, Fluent Bit HTTP input, or custom SIEM webhooks).
type WebhookSink struct {
	endpoint       string
	headers        map[string]string
	batchSize      int
	maxBatchBytes  int
	wrapField      string
	client         *http.Client
	maxAttempts    int
	retryBaseDelay time.Duration

	redactorMu sync.RWMutex
	redactor   *httpclient.Redactor
}

// NewWebhookSink creates a generic HTTP JSON webhook sink honoring HTTP_PROXY/NO_PROXY.
func NewWebhookSink(cfg config.WebhookSinkConfig) *WebhookSink {
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = defaultMaxBatchSize
	}
	headers := make(map[string]string, len(cfg.Headers))
	redactor := httpclient.NewRedactor()
	for k, v := range cfg.Headers {
		headers[k] = v
		if httpclient.IsGlobalSecretHeaderName(k) {
			redactor.Add(v)
		}
	}

	return &WebhookSink{
		endpoint:       strings.TrimSpace(cfg.Endpoint),
		headers:        headers,
		batchSize:      batchSize,
		maxBatchBytes:  defaultMaxBatchBytes,
		wrapField:      strings.TrimSpace(cfg.WrapField),
		client:         defaultSinkHTTPClient(false),
		maxAttempts:    defaultMaxAttempts,
		retryBaseDelay: defaultRetryBaseDelay,
		redactor:       redactor,
	}
}

// SetRedactor attaches a shared credential redactor.
func (s *WebhookSink) SetRedactor(r *httpclient.Redactor) {
	if r == nil {
		return
	}
	for k, v := range s.headers {
		if httpclient.IsGlobalSecretHeaderName(k) {
			r.Add(v)
		}
	}
	s.redactorMu.Lock()
	s.redactor = r
	s.redactorMu.Unlock()
}

func (s *WebhookSink) currentRedactor() *httpclient.Redactor {
	s.redactorMu.RLock()
	r := s.redactor
	s.redactorMu.RUnlock()
	return r
}

// Name returns the sink identifier.
func (s *WebhookSink) Name() string {
	return "webhook"
}

type rawWebhookEvent struct {
	raw json.RawMessage
}

// WriteLogs chunks events by BatchSize and 2 MiB byte cap and posts JSON payloads with retry.
func (s *WebhookSink) WriteLogs(ctx context.Context, events []model.LogEvent) error {
	if len(events) == 0 || s.endpoint == "" {
		return nil
	}

	batchSize := s.batchSize
	if batchSize <= 0 {
		batchSize = defaultMaxBatchSize
	}
	batchBytes := s.maxBatchBytes
	if batchBytes <= 0 {
		batchBytes = defaultMaxBatchBytes
	}

	encoded := make([]rawWebhookEvent, 0, len(events))
	for _, ev := range events {
		raw, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("marshal webhook event: %w", err)
		}
		encoded = append(encoded, rawWebhookEvent{raw: raw})
	}

	batches := sliceBatches(encoded, batchSize, batchBytes, func(item rawWebhookEvent) int {
		return len(item.raw) + 1
	})
	redactor := s.currentRedactor()
	for _, batch := range batches {
		rawSlice := make([]json.RawMessage, len(batch))
		for i, item := range batch {
			rawSlice[i] = item.raw
		}
		var payload any = rawSlice
		if s.wrapField != "" {
			payload = map[string]any{s.wrapField: rawSlice}
		}

		body, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("marshal webhook payload: %w", err)
		}

		if err := postJSONWithRetry(ctx, s.client, "webhook", s.endpoint, s.headers, body, s.maxAttempts, s.retryBaseDelay, redactor); err != nil {
			return err
		}
	}
	return nil
}
