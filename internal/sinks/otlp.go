package sinks

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

const (
	otlpScopeName         = "github.com/odysseylab-org/cloudflare-telemetry"
	defaultMaxBatchSize   = 500
	defaultMaxAttempts    = 3
	defaultRetryBaseDelay = 250 * time.Millisecond
)

// OTLPSink exports normalized logs and metrics over OTLP/HTTP JSON.
type OTLPSink struct {
	logsEndpoint    string
	metricsEndpoint string
	headers         map[string]string
	serviceName     string
	client          *http.Client
	maxBatchSize    int
	maxAttempts     int
	retryBaseDelay  time.Duration
}

// NewOTLPSink creates a standards-compliant OTLP/HTTP JSON exporter.
// If client is nil, a default http.Client honoring HTTP_PROXY/NO_PROXY is used.
func NewOTLPSink(cfg config.OTLPSinkConfig, client *http.Client) *OTLPSink {
	if client == nil {
		client = defaultHTTPClient()
	}
	serviceName := cfg.ServiceName
	if serviceName == "" {
		serviceName = "cloudflare-telemetry"
	}
	headers := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		headers[k] = v
	}
	return &OTLPSink{
		logsEndpoint:    strings.TrimSpace(cfg.LogsEndpoint),
		metricsEndpoint: strings.TrimSpace(cfg.MetricsEndpoint),
		headers:         headers,
		serviceName:     serviceName,
		client:          client,
		maxBatchSize:    defaultMaxBatchSize,
		maxAttempts:     defaultMaxAttempts,
		retryBaseDelay:  defaultRetryBaseDelay,
	}
}

func defaultHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	transport.MaxIdleConnsPerHost = 16
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Name returns the sink identifier.
func (s *OTLPSink) Name() string {
	return "otlp"
}

// WriteLogs sends LogEvents to the configured OTLP/HTTP logs endpoint in bounded batches.
func (s *OTLPSink) WriteLogs(ctx context.Context, events []model.LogEvent) error {
	if len(events) == 0 || s.logsEndpoint == "" {
		return nil
	}

	now := time.Now().UTC()
	nowNano := strconv.FormatInt(now.UnixNano(), 10)
	records := make([]otlpLogRecord, 0, len(events))
	for _, ev := range events {
		ts := ev.Timestamp
		if ts.IsZero() {
			ts = now
		}
		sevNum, sevText := mapSeverity(ev.Severity)
		rec := otlpLogRecord{
			TimeUnixNano:         strconv.FormatInt(ts.UTC().UnixNano(), 10),
			ObservedTimeUnixNano: nowNano,
			SeverityNumber:       sevNum,
			SeverityText:         sevText,
			Attributes:           buildLogAttributes(ev),
		}
		if ev.Message != "" {
			msg := ev.Message
			rec.Body = &otlpAnyValue{StringValue: &msg}
		}
		records = append(records, rec)
	}

	batchSize := s.maxBatchSize
	if batchSize <= 0 {
		batchSize = defaultMaxBatchSize
	}

	for start := 0; start < len(records); start += batchSize {
		end := start + batchSize
		if end > len(records) {
			end = len(records)
		}
		payload := otlpLogsRequest{
			ResourceLogs: []otlpResourceLogs{
				{
					Resource: otlpResource{
						Attributes: []otlpKeyValue{
							otlpStringKV("service.name", s.serviceName),
						},
					},
					ScopeLogs: []otlpScopeLogs{
						{
							Scope:      otlpScope{Name: otlpScopeName},
							LogRecords: records[start:end],
						},
					},
				},
			},
		}
		if err := s.postJSON(ctx, s.logsEndpoint, payload); err != nil {
			return err
		}
	}
	return nil
}

// WriteMetrics sends MetricSamples to the configured OTLP/HTTP metrics endpoint in bounded batches.
func (s *OTLPSink) WriteMetrics(ctx context.Context, samples []model.MetricSample) error {
	if len(samples) == 0 || s.metricsEndpoint == "" {
		return nil
	}

	batchSize := s.maxBatchSize
	if batchSize <= 0 {
		batchSize = defaultMaxBatchSize
	}

	for start := 0; start < len(samples); start += batchSize {
		end := start + batchSize
		if end > len(samples) {
			end = len(samples)
		}
		if err := s.writeMetricsBatch(ctx, samples[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func (s *OTLPSink) writeMetricsBatch(ctx context.Context, samples []model.MetricSample) error {
	type metricBucket struct {
		name       string
		help       string
		metricType model.MetricType
		points     []otlpNumberDataPoint
	}

	buckets := make(map[string]*metricBucket)
	names := make([]string, 0)
	now := time.Now().UTC()

	for _, sample := range samples {
		if sample.Name == "" {
			continue
		}
		b, ok := buckets[sample.Name]
		if !ok {
			b = &metricBucket{
				name:       sample.Name,
				help:       sample.Help,
				metricType: sample.Type,
			}
			buckets[sample.Name] = b
			names = append(names, sample.Name)
		} else if b.help == "" && sample.Help != "" {
			b.help = sample.Help
		}

		ts := sample.Timestamp
		if ts.IsZero() {
			ts = now
		}
		val := sample.Value
		b.points = append(b.points, otlpNumberDataPoint{
			TimeUnixNano: strconv.FormatInt(ts.UTC().UnixNano(), 10),
			AsDouble:     &val,
			Attributes:   buildStringMapAttributes(sample.Labels),
		})
	}

	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)

	metrics := make([]otlpMetric, 0, len(names))
	for _, name := range names {
		b := buckets[name]
		m := otlpMetric{
			Name:        b.name,
			Description: b.help,
		}
		switch b.metricType {
		case model.MetricCounter:
			m.Sum = &otlpSum{
				DataPoints:             b.points,
				AggregationTemporality: 1, // AGGREGATION_TEMPORALITY_DELTA
				IsMonotonic:            true,
			}
		default:
			m.Gauge = &otlpGauge{
				DataPoints: b.points,
			}
		}
		metrics = append(metrics, m)
	}

	payload := otlpMetricsRequest{
		ResourceMetrics: []otlpResourceMetrics{
			{
				Resource: otlpResource{
					Attributes: []otlpKeyValue{
						otlpStringKV("service.name", s.serviceName),
					},
				},
				ScopeMetrics: []otlpScopeMetrics{
					{
						Scope:   otlpScope{Name: otlpScopeName},
						Metrics: metrics,
					},
				},
			},
		},
	}

	return s.postJSON(ctx, s.metricsEndpoint, payload)
}

func (s *OTLPSink) postJSON(ctx context.Context, endpoint string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal otlp payload: %w", err)
	}
	return postJSONWithRetry(ctx, s.client, "otlp", endpoint, s.headers, body, s.maxAttempts, s.retryBaseDelay)
}

func isRetryableStatus(code int) bool {
	return code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || (code >= 500 && code <= 599)
}

func sanitizeEndpointForError(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func redactHeaderSecrets(msg string, headers map[string]string) string {
	out := msg
	for k, v := range headers {
		val := strings.TrimSpace(v)
		if val == "" {
			continue
		}
		kl := strings.ToLower(k)
		if kl == "authorization" || strings.Contains(kl, "token") || strings.Contains(kl, "key") || strings.Contains(kl, "secret") {
			out = strings.ReplaceAll(out, val, "[REDACTED]")
			// Also redact bare token after "Bearer "/"Splunk " prefix.
			if parts := strings.Fields(val); len(parts) == 2 && len(parts[1]) >= 6 {
				out = strings.ReplaceAll(out, parts[1], "[REDACTED]")
			}
		}
	}
	return out
}

func sinkRetryDelay(retryAfter string, baseDelay time.Duration, attempt int) time.Duration {
	ra := strings.TrimSpace(retryAfter)
	if ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
			if secs > 300 {
				secs = 300
			}
			return time.Duration(secs) * time.Second
		}
		if t, err := http.ParseTime(ra); err == nil {
			if d := time.Until(t); d > 0 {
				if d > 5*time.Minute {
					d = 5 * time.Minute
				}
				return d
			}
		}
	}
	d := baseDelay * time.Duration(1<<attempt)
	// ±25% jitter
	return time.Duration(float64(d) * (0.75 + rand.Float64()*0.5))
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func postJSONWithRetry(
	ctx context.Context,
	client *http.Client,
	sinkLabel string,
	endpoint string,
	headers map[string]string,
	body []byte,
	maxAttempts int,
	baseDelay time.Duration,
) error {
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxAttempts
	}
	if baseDelay <= 0 {
		baseDelay = defaultRetryBaseDelay
	}
	safeEndpoint := sanitizeEndpointForError(endpoint)

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("create %s request: %s", sinkLabel, redactHeaderSecrets(err.Error(), headers))
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("post %s %s: %s", sinkLabel, safeEndpoint, redactHeaderSecrets(err.Error(), headers))
			if ctx.Err() != nil {
				return lastErr
			}
			if attempt+1 < maxAttempts {
				delay := sinkRetryDelay("", baseDelay, attempt)
				if waitErr := sleepWithContext(ctx, delay); waitErr != nil {
					return waitErr
				}
			}
			continue
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			return nil
		}

		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()

		lastErr = fmt.Errorf("%s %s returned status %d: %s",
			sinkLabel, safeEndpoint, resp.StatusCode,
			redactHeaderSecrets(strings.TrimSpace(string(errBody)), headers))
		if !isRetryableStatus(resp.StatusCode) {
			return lastErr
		}
		if attempt+1 < maxAttempts {
			delay := sinkRetryDelay(resp.Header.Get("Retry-After"), baseDelay, attempt)
			if waitErr := sleepWithContext(ctx, delay); waitErr != nil {
				return waitErr
			}
		}
	}
	return lastErr
}

func buildLogAttributes(ev model.LogEvent) []otlpKeyValue {
	attrs := make([]otlpKeyValue, 0, len(ev.Attributes)+5)
	if ev.Dataset != "" {
		attrs = append(attrs, otlpStringKV("cloudflare.dataset", ev.Dataset))
	}
	if ev.Zone != "" {
		attrs = append(attrs, otlpStringKV("cloudflare.zone", ev.Zone))
	}
	if ev.ZoneID != "" {
		attrs = append(attrs, otlpStringKV("cloudflare.zone_id", ev.ZoneID))
	}
	if ev.AccountID != "" {
		attrs = append(attrs, otlpStringKV("cloudflare.account_id", ev.AccountID))
	}
	if ev.RayID != "" {
		attrs = append(attrs, otlpStringKV("cloudflare.ray_id", ev.RayID))
	}

	if len(ev.Attributes) > 0 {
		keys := make([]string, 0, len(ev.Attributes))
		for k := range ev.Attributes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := ev.Attributes[k]
			if v == nil {
				continue
			}
			attrs = append(attrs, otlpKeyValue{
				Key:   k,
				Value: toOTLPAnyValue(v),
			})
		}
	}
	return attrs
}

func buildStringMapAttributes(labels map[string]string) []otlpKeyValue {
	if len(labels) == 0 {
		return nil
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	attrs := make([]otlpKeyValue, 0, len(keys))
	for _, k := range keys {
		attrs = append(attrs, otlpStringKV(k, labels[k]))
	}
	return attrs
}

func otlpStringKV(k, v string) otlpKeyValue {
	val := v
	return otlpKeyValue{
		Key:   k,
		Value: otlpAnyValue{StringValue: &val},
	}
}

func toOTLPAnyValue(v any) otlpAnyValue {
	switch val := v.(type) {
	case string:
		s := val
		return otlpAnyValue{StringValue: &s}
	case bool:
		b := val
		return otlpAnyValue{BoolValue: &b}
	case int:
		s := strconv.FormatInt(int64(val), 10)
		return otlpAnyValue{IntValue: &s}
	case int32:
		s := strconv.FormatInt(int64(val), 10)
		return otlpAnyValue{IntValue: &s}
	case int64:
		s := strconv.FormatInt(val, 10)
		return otlpAnyValue{IntValue: &s}
	case uint:
		s := strconv.FormatUint(uint64(val), 10)
		return otlpAnyValue{IntValue: &s}
	case uint32:
		s := strconv.FormatUint(uint64(val), 10)
		return otlpAnyValue{IntValue: &s}
	case uint64:
		s := strconv.FormatUint(val, 10)
		return otlpAnyValue{IntValue: &s}
	case float32:
		f := float64(val)
		return otlpAnyValue{DoubleValue: &f}
	case float64:
		f := val
		return otlpAnyValue{DoubleValue: &f}
	default:
		s := fmt.Sprint(val)
		return otlpAnyValue{StringValue: &s}
	}
}

func mapSeverity(sev string) (int, string) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "trace":
		return 1, "TRACE"
	case "debug":
		return 5, "DEBUG"
	case "warn", "warning":
		return 13, "WARN"
	case "error", "err":
		return 17, "ERROR"
	case "fatal", "critical":
		return 21, "FATAL"
	default:
		return 9, "INFO"
	}
}

type otlpLogsRequest struct {
	ResourceLogs []otlpResourceLogs `json:"resourceLogs"`
}

type otlpResourceLogs struct {
	Resource  otlpResource    `json:"resource"`
	ScopeLogs []otlpScopeLogs `json:"scopeLogs"`
}

type otlpScopeLogs struct {
	Scope      otlpScope       `json:"scope"`
	LogRecords []otlpLogRecord `json:"logRecords"`
}

type otlpLogRecord struct {
	TimeUnixNano         string         `json:"timeUnixNano"`
	ObservedTimeUnixNano string         `json:"observedTimeUnixNano,omitempty"`
	SeverityNumber       int            `json:"severityNumber,omitempty"`
	SeverityText         string         `json:"severityText,omitempty"`
	Body                 *otlpAnyValue  `json:"body,omitempty"`
	Attributes           []otlpKeyValue `json:"attributes,omitempty"`
}

type otlpMetricsRequest struct {
	ResourceMetrics []otlpResourceMetrics `json:"resourceMetrics"`
}

type otlpResourceMetrics struct {
	Resource     otlpResource       `json:"resource"`
	ScopeMetrics []otlpScopeMetrics `json:"scopeMetrics"`
}

type otlpScopeMetrics struct {
	Scope   otlpScope    `json:"scope"`
	Metrics []otlpMetric `json:"metrics"`
}

type otlpMetric struct {
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	Gauge       *otlpGauge `json:"gauge,omitempty"`
	Sum         *otlpSum   `json:"sum,omitempty"`
}

type otlpGauge struct {
	DataPoints []otlpNumberDataPoint `json:"dataPoints"`
}

type otlpSum struct {
	DataPoints             []otlpNumberDataPoint `json:"dataPoints"`
	AggregationTemporality int                   `json:"aggregationTemporality"`
	IsMonotonic            bool                  `json:"isMonotonic"`
}

type otlpNumberDataPoint struct {
	Attributes   []otlpKeyValue `json:"attributes,omitempty"`
	TimeUnixNano string         `json:"timeUnixNano"`
	AsDouble     *float64       `json:"asDouble,omitempty"`
}

type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes,omitempty"`
}

type otlpScope struct {
	Name string `json:"name"`
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

type otlpAnyValue struct {
	StringValue *string  `json:"stringValue,omitempty"`
	BoolValue   *bool    `json:"boolValue,omitempty"`
	IntValue    *string  `json:"intValue,omitempty"`
	DoubleValue *float64 `json:"doubleValue,omitempty"`
}
