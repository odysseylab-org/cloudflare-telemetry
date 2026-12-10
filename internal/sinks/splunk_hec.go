package sinks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/httpclient"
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
	maxBatchBytes  int
	client         *http.Client
	maxAttempts    int
	retryBaseDelay time.Duration

	redactorMu sync.RWMutex
	redactor   *httpclient.Redactor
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

	token := strings.TrimSpace(cfg.Token)
	return &SplunkHECSink{
		endpoint:       strings.TrimSpace(cfg.Endpoint),
		token:          token,
		index:          strings.TrimSpace(cfg.Index),
		source:         source,
		sourceType:     sourceType,
		host:           host,
		batchSize:      batchSize,
		maxBatchBytes:  defaultMaxBatchBytes,
		client:         defaultSinkHTTPClient(cfg.TLSInsecureSkipVerify),
		maxAttempts:    defaultMaxAttempts,
		retryBaseDelay: defaultRetryBaseDelay,
		redactor:       httpclient.NewRedactor(token),
	}
}

// SetRedactor attaches a shared credential redactor and registers the HEC token.
func (s *SplunkHECSink) SetRedactor(r *httpclient.Redactor) {
	if r == nil {
		return
	}
	r.Add(s.token)
	s.redactorMu.Lock()
	s.redactor = r
	s.redactorMu.Unlock()
}

func (s *SplunkHECSink) currentRedactor() *httpclient.Redactor {
	s.redactorMu.RLock()
	r := s.redactor
	s.redactorMu.RUnlock()
	return r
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

// WriteLogs chunks events by BatchSize and 2 MiB byte cap and posts NDJSON HEC payloads with retry.
func (s *SplunkHECSink) WriteLogs(ctx context.Context, events []model.LogEvent) error {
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

	headers := map[string]string{
		"Authorization": "Splunk " + s.token,
	}

	now := time.Now().UTC()
	lines := make([][]byte, 0, len(events))
	for _, ev := range events {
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
		raw = append(raw, '\n')
		lines = append(lines, raw)
	}

	batches := sliceBatches(lines, batchSize, batchBytes, func(line []byte) int {
		return len(line)
	})
	redactor := s.currentRedactor()
	for _, batch := range batches {
		var buf bytes.Buffer
		for _, line := range batch {
			buf.Write(line)
		}
		if err := postJSONWithRetry(ctx, s.client, "splunk_hec", s.endpoint, headers, buf.Bytes(), s.maxAttempts, s.retryBaseDelay, redactor); err != nil {
			if s.token != "" && strings.Contains(err.Error(), s.token) {
				return fmt.Errorf("splunk_hec delivery failed (redacted)")
			}
			return err
		}
	}
	return nil
}
