package sinks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/httpclient"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

const lokiStreamHeaderOverheadBytes = 256

// LokiSink pushes normalized log events to Grafana Loki via /loki/api/v1/push.
type LokiSink struct {
	endpoint       string
	labels         map[string]string
	tenantID       string
	headers        map[string]string
	client         *http.Client
	maxBatchSize   int
	maxBatchBytes  int
	maxAttempts    int
	retryBaseDelay time.Duration

	redactorMu sync.RWMutex
	redactor   *httpclient.Redactor
}

// NewLokiSink creates a native Loki JSON push sink.
// If client is nil, a shared httpclient with 15s timeout is used.
func NewLokiSink(cfg config.LokiSinkConfig, client *http.Client) *LokiSink {
	if client == nil {
		client = defaultSinkHTTPClient(false)
	}
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if endpoint != "" && !strings.HasSuffix(endpoint, "/loki/api/v1/push") {
		endpoint += "/loki/api/v1/push"
	}
	labels := make(map[string]string, len(cfg.Labels))
	for k, v := range cfg.Labels {
		labels[k] = v
	}
	if _, ok := labels["job"]; !ok {
		labels["job"] = "cloudflare"
	}
	headers := make(map[string]string, len(cfg.Headers))
	redactor := httpclient.NewRedactor()
	for k, v := range cfg.Headers {
		headers[k] = v
		if httpclient.IsGlobalSecretHeaderName(k) {
			redactor.Add(v)
		}
	}
	return &LokiSink{
		endpoint:       endpoint,
		labels:         labels,
		tenantID:       strings.TrimSpace(cfg.TenantID),
		headers:        headers,
		client:         client,
		maxBatchSize:   defaultMaxBatchSize,
		maxBatchBytes:  defaultMaxBatchBytes,
		maxAttempts:    defaultMaxAttempts,
		retryBaseDelay: defaultRetryBaseDelay,
		redactor:       redactor,
	}
}

// SetRedactor attaches a shared credential redactor.
func (s *LokiSink) SetRedactor(r *httpclient.Redactor) {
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

func (s *LokiSink) currentRedactor() *httpclient.Redactor {
	s.redactorMu.RLock()
	r := s.redactor
	s.redactorMu.RUnlock()
	return r
}

// Name returns the sink identifier.
func (s *LokiSink) Name() string {
	return "loki"
}

type lokiEntry struct {
	tsNano int64
	line   string
}

type lokiFormattedEvent struct {
	streamLabels map[string]string
	streamKey    string
	tsNano       int64
	line         string
	encodedSize  int
}

type lokiStreamBucket struct {
	labels  map[string]string
	entries []lokiEntry
}

type lokiPushRequest struct {
	Streams []lokiStream `json:"streams"`
}

type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

// WriteLogs groups events by low-cardinality stream labels, sorts entries
// chronologically, slices into count- and byte-bounded batches (accounting for
// JSON-escaped line lengths + stream label overhead), and pushes to Loki.
func (s *LokiSink) WriteLogs(ctx context.Context, events []model.LogEvent) error {
	if len(events) == 0 || s.endpoint == "" {
		return nil
	}

	batchSize := s.maxBatchSize
	if batchSize <= 0 {
		batchSize = defaultMaxBatchSize
	}
	batchBytes := s.maxBatchBytes
	if batchBytes <= 0 {
		batchBytes = defaultMaxBatchBytes
	}

	now := time.Now().UTC()
	ordered := make([]model.LogEvent, len(events))
	copy(ordered, events)
	for i := range ordered {
		if ordered[i].Timestamp.IsZero() {
			ordered[i].Timestamp = now
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].Timestamp.Before(ordered[j].Timestamp)
	})

	formatted := make([]lokiFormattedEvent, 0, len(ordered))
	for _, ev := range ordered {
		streamLabels := make(map[string]string, len(s.labels)+2)
		for k, v := range s.labels {
			streamLabels[k] = v
		}
		if ev.Dataset != "" {
			streamLabels["dataset"] = ev.Dataset
		}
		if ev.Zone != "" {
			streamLabels["zone"] = ev.Zone
		}
		key := canonicalLabelKey(streamLabels)
		line, err := formatLokiLine(ev, ev.Timestamp)
		if err != nil {
			return fmt.Errorf("marshal loki log line: %w", err)
		}
		tsNano := ev.Timestamp.UTC().UnixNano()
		pairBytes, err := json.Marshal([2]string{strconv.FormatInt(tsNano, 10), line})
		if err != nil {
			return fmt.Errorf("estimate loki entry size: %w", err)
		}
		// Include per-stream label overhead margin so multi-stream batches stay safely below Loki's 4 MiB limit.
		estSize := len(pairBytes) + 2 + lokiStreamHeaderOverheadBytes
		formatted = append(formatted, lokiFormattedEvent{
			streamLabels: streamLabels,
			streamKey:    key,
			tsNano:       tsNano,
			line:         line,
			encodedSize:  estSize,
		})
	}

	batches := sliceBatches(formatted, batchSize, batchBytes, func(item lokiFormattedEvent) int {
		return item.encodedSize
	})
	for _, batch := range batches {
		if err := s.pushFormattedBatch(ctx, batch); err != nil {
			return err
		}
	}
	return nil
}

func (s *LokiSink) pushFormattedBatch(ctx context.Context, items []lokiFormattedEvent) error {
	buckets := make(map[string]*lokiStreamBucket)
	streamKeys := make([]string, 0)

	for _, item := range items {
		b, ok := buckets[item.streamKey]
		if !ok {
			b = &lokiStreamBucket{labels: item.streamLabels}
			buckets[item.streamKey] = b
			streamKeys = append(streamKeys, item.streamKey)
		}
		b.entries = append(b.entries, lokiEntry{
			tsNano: item.tsNano,
			line:   item.line,
		})
	}

	sort.Strings(streamKeys)

	streams := make([]lokiStream, 0, len(streamKeys))
	for _, key := range streamKeys {
		b := buckets[key]
		sort.SliceStable(b.entries, func(i, j int) bool {
			return b.entries[i].tsNano < b.entries[j].tsNano
		})
		values := make([][2]string, len(b.entries))
		for i, e := range b.entries {
			values[i] = [2]string{strconv.FormatInt(e.tsNano, 10), e.line}
		}
		streams = append(streams, lokiStream{
			Stream: b.labels,
			Values: values,
		})
	}

	payload, err := json.Marshal(lokiPushRequest{Streams: streams})
	if err != nil {
		return fmt.Errorf("marshal loki push request: %w", err)
	}

	headers := make(map[string]string, len(s.headers)+1)
	for k, v := range s.headers {
		if s.tenantID != "" && strings.EqualFold(k, "X-Scope-OrgID") {
			continue
		}
		headers[k] = v
	}
	if s.tenantID != "" {
		headers["X-Scope-OrgID"] = s.tenantID
	}

	return postJSONWithRetry(ctx, s.client, "loki", s.endpoint, headers, payload, s.maxAttempts, s.retryBaseDelay, s.currentRedactor())
}

func formatLokiLine(ev model.LogEvent, ts time.Time) (string, error) {
	line := make(map[string]any, len(ev.Attributes)+8)
	// Flatten attributes first so canonical top-level fields are never overwritten.
	for k, v := range ev.Attributes {
		if v == nil {
			continue
		}
		line[k] = v
	}

	line["timestamp"] = ts.UTC().Format(time.RFC3339Nano)
	if ev.Dataset != "" {
		line["dataset"] = ev.Dataset
	}
	if ev.Zone != "" {
		line["zone"] = ev.Zone
	}
	if ev.ZoneID != "" {
		line["zone_id"] = ev.ZoneID
	}
	if ev.AccountID != "" {
		line["account_id"] = ev.AccountID
	}
	if ev.RayID != "" {
		line["ray_id"] = ev.RayID
	}
	if ev.Severity != "" {
		line["severity"] = ev.Severity
	}
	if ev.Message != "" {
		line["message"] = ev.Message
	}

	raw, err := json.Marshal(line)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func canonicalLabelKey(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte('\x00')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(labels[k])
	}
	return b.String()
}
