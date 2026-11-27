package sinks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

// LokiSink pushes normalized log events to Grafana Loki via /loki/api/v1/push.
type LokiSink struct {
	endpoint       string
	labels         map[string]string
	tenantID       string
	client         *http.Client
	maxBatchSize   int
	maxAttempts    int
	retryBaseDelay time.Duration
}

// NewLokiSink creates a native Loki JSON push sink.
// If client is nil, a default http.Client honoring HTTP_PROXY/NO_PROXY is used.
func NewLokiSink(cfg config.LokiSinkConfig, client *http.Client) *LokiSink {
	if client == nil {
		client = defaultHTTPClient()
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
	return &LokiSink{
		endpoint:       endpoint,
		labels:         labels,
		tenantID:       strings.TrimSpace(cfg.TenantID),
		client:         client,
		maxBatchSize:   defaultMaxBatchSize,
		maxAttempts:    defaultMaxAttempts,
		retryBaseDelay: defaultRetryBaseDelay,
	}
}

// Name returns the sink identifier.
func (s *LokiSink) Name() string {
	return "loki"
}

type lokiEntry struct {
	tsNano int64
	line   string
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
// chronologically per stream, and pushes them to Loki in bounded batches with retry.
func (s *LokiSink) WriteLogs(ctx context.Context, events []model.LogEvent) error {
	if len(events) == 0 || s.endpoint == "" {
		return nil
	}

	batchSize := s.maxBatchSize
	if batchSize <= 0 {
		batchSize = defaultMaxBatchSize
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

	for start := 0; start < len(ordered); start += batchSize {
		end := start + batchSize
		if end > len(ordered) {
			end = len(ordered)
		}
		if err := s.pushBatch(ctx, ordered[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func (s *LokiSink) pushBatch(ctx context.Context, events []model.LogEvent) error {
	buckets := make(map[string]*lokiStreamBucket)
	streamKeys := make([]string, 0)

	for _, ev := range events {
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
		b, ok := buckets[key]
		if !ok {
			b = &lokiStreamBucket{labels: streamLabels}
			buckets[key] = b
			streamKeys = append(streamKeys, key)
		}

		ts := ev.Timestamp
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		line, err := formatLokiLine(ev, ts)
		if err != nil {
			return fmt.Errorf("marshal loki log line: %w", err)
		}
		b.entries = append(b.entries, lokiEntry{
			tsNano: ts.UTC().UnixNano(),
			line:   line,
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

	var headers map[string]string
	if s.tenantID != "" {
		headers = map[string]string{"X-Scope-OrgID": s.tenantID}
	}

	return postJSONWithRetry(ctx, s.client, "loki", s.endpoint, headers, payload, s.maxAttempts, s.retryBaseDelay)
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
