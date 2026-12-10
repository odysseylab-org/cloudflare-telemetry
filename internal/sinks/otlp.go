package sinks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

const (
	otlpScopeName          = "github.com/odysseylab-org/cloudflare-telemetry"
	defaultMaxBatchSize    = 500
	defaultMaxAttempts     = 3
	defaultRetryBaseDelay  = 250 * time.Millisecond
	defaultSinkHTTPTimeout = 15 * time.Second
)

// OTLPSink exports normalized logs and metrics over OTLP/HTTP JSON.
type OTLPSink struct {
	logsEndpoint    string
	metricsEndpoint string
	headers         map[string]string
	serviceName     string
	client          *http.Client
	maxBatchSize    int
	maxBatchBytes   int
	maxAttempts     int
	retryBaseDelay  time.Duration

	redactorMu sync.RWMutex
	redactor   *httpclient.Redactor
}

// NewOTLPSink creates a standards-compliant OTLP/HTTP JSON exporter.
// If client is nil, a shared httpclient with 15s timeout is used.
func NewOTLPSink(cfg config.OTLPSinkConfig, client *http.Client) *OTLPSink {
	if client == nil {
		client = defaultSinkHTTPClient(false)
	}
	serviceName := cfg.ServiceName
	if serviceName == "" {
		serviceName = "cloudflare-telemetry"
	}
	headers := make(map[string]string, len(cfg.Headers))
	redactor := httpclient.NewRedactor()
	for k, v := range cfg.Headers {
		headers[k] = v
		if httpclient.IsGlobalSecretHeaderName(k) {
			redactor.Add(v)
		}
	}
	return &OTLPSink{
		logsEndpoint:    strings.TrimSpace(cfg.LogsEndpoint),
		metricsEndpoint: strings.TrimSpace(cfg.MetricsEndpoint),
		headers:         headers,
		serviceName:     serviceName,
		client:          client,
		maxBatchSize:    defaultMaxBatchSize,
		maxBatchBytes:   defaultMaxBatchBytes,
		maxAttempts:     defaultMaxAttempts,
		retryBaseDelay:  defaultRetryBaseDelay,
		redactor:        redactor,
	}
}

// SetRedactor attaches a shared credential redactor.
func (s *OTLPSink) SetRedactor(r *httpclient.Redactor) {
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

func (s *OTLPSink) currentRedactor() *httpclient.Redactor {
	s.redactorMu.RLock()
	r := s.redactor
	s.redactorMu.RUnlock()
	return r
}

func defaultSinkHTTPClient(tlsInsecureSkipVerify bool) *http.Client {
	return httpclient.NewClient(httpclient.ClientOptions{
		Timeout:               defaultSinkHTTPTimeout,
		TLSInsecureSkipVerify: tlsInsecureSkipVerify,
	})
}

// Name returns the sink identifier.
func (s *OTLPSink) Name() string {
	return "otlp"
}

type sizedOTLPLogRecord struct {
	rec  otlpLogRecord
	size int
}

// WriteLogs sends LogEvents to the configured OTLP/HTTP logs endpoint in count- and byte-bounded batches.
func (s *OTLPSink) WriteLogs(ctx context.Context, events []model.LogEvent) error {
	if len(events) == 0 || s.logsEndpoint == "" {
		return nil
	}

	now := time.Now().UTC()
	nowNano := strconv.FormatInt(now.UnixNano(), 10)
	sized := make([]sizedOTLPLogRecord, 0, len(events))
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
		raw, err := json.Marshal(rec)
		if err != nil {
			return fmt.Errorf("marshal otlp log record: %w", err)
		}
		sized = append(sized, sizedOTLPLogRecord{rec: rec, size: len(raw) + 1})
	}

	batchSize := s.maxBatchSize
	if batchSize <= 0 {
		batchSize = defaultMaxBatchSize
	}
	batchBytes := s.maxBatchBytes
	if batchBytes <= 0 {
		batchBytes = defaultMaxBatchBytes
	}

	batches := sliceBatches(sized, batchSize, batchBytes, func(item sizedOTLPLogRecord) int {
		return item.size
	})
	for _, batch := range batches {
		records := make([]otlpLogRecord, len(batch))
		for i, item := range batch {
			records[i] = item.rec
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
							LogRecords: records,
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

// WriteMetrics sends MetricSamples to the configured OTLP/HTTP metrics endpoint in count-bounded batches.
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
	return postJSONWithRetry(ctx, s.client, "otlp", endpoint, s.headers, body, s.maxAttempts, s.retryBaseDelay, s.currentRedactor())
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
	redactor *httpclient.Redactor,
) error {
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxAttempts
	}
	if baseDelay <= 0 {
		baseDelay = defaultRetryBaseDelay
	}
	_, _, _, err := httpclient.Do(ctx, client, func(reqCtx context.Context) (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return req, nil
	}, httpclient.RetryConfig{
		MaxAttempts:       maxAttempts,
		BaseDelay:         baseDelay,
		MaxErrorBodyBytes: httpclient.DefaultMaxErrorBodyBytes,
	}, redactor)
	if err != nil {
		var rlErr *httpclient.RateLimitError
		if errors.As(err, &rlErr) {
			return fmt.Errorf("%s %s returned status %d: %s", sinkLabel, redactor.SanitizeEndpoint(endpoint), rlErr.StatusCode, rlErr.Body)
		}
		var httpErr *httpclient.HTTPError
		if errors.As(err, &httpErr) {
			return fmt.Errorf("%s %s returned status %d: %s", sinkLabel, httpErr.Endpoint, httpErr.StatusCode, httpErr.Body)
		}
		return fmt.Errorf("post %s %s: %w", sinkLabel, redactor.SanitizeEndpoint(endpoint), err)
	}
	return nil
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
