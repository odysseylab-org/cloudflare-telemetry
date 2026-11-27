package sinks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

func TestOTLPSink_LogsAndMetrics(t *testing.T) {
	var (
		mu             sync.Mutex
		gotLogsAuth    string
		gotLogsPayload map[string]any
		gotMetricsBody map[string]any
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var parsed map[string]any
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Errorf("unmarshal body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/logs":
			gotLogsAuth = r.Header.Get("Authorization")
			gotLogsPayload = parsed
		case "/v1/metrics":
			gotMetricsBody = parsed
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink := NewOTLPSink(config.OTLPSinkConfig{
		Enabled:         true,
		LogsEndpoint:    srv.URL + "/v1/logs",
		MetricsEndpoint: srv.URL + "/v1/metrics",
		ServiceName:     "cf-test-svc",
		Headers: map[string]string{
			"Authorization": "Bearer secret-token",
		},
	}, srv.Client())

	ts := time.Date(2026, 11, 20, 12, 0, 0, 123456789, time.UTC)
	events := []model.LogEvent{
		{
			Timestamp: ts,
			Dataset:   "firewall",
			Zone:      "example.com",
			RayID:     "abcdef0123456789",
			Severity:  "warn",
			Message:   "WAF blocked request",
			Attributes: map[string]any{
				"client.ip":       "198.51.100.1",
				"client.asn":      13335,
				"security.action": "block",
				"tls.verified":    true,
			},
		},
	}

	if err := sink.WriteLogs(context.Background(), events); err != nil {
		t.Fatalf("WriteLogs error: %v", err)
	}

	mu.Lock()
	if gotLogsAuth != "Bearer secret-token" {
		t.Fatalf("expected Authorization header, got %q", gotLogsAuth)
	}
	resLogs, ok := gotLogsPayload["resourceLogs"].([]any)
	if !ok || len(resLogs) != 1 {
		t.Fatalf("expected 1 resourceLogs entry, got %#v", gotLogsPayload["resourceLogs"])
	}
	rl := resLogs[0].(map[string]any)
	resAttrs := rl["resource"].(map[string]any)["attributes"].([]any)
	foundSvc := false
	for _, a := range resAttrs {
		kv := a.(map[string]any)
		if kv["key"] == "service.name" {
			val := kv["value"].(map[string]any)["stringValue"]
			if val == "cf-test-svc" {
				foundSvc = true
			}
		}
	}
	if !foundSvc {
		t.Fatalf("service.name resource attribute not found in %#v", resAttrs)
	}

	scopeLogs := rl["scopeLogs"].([]any)[0].(map[string]any)
	logRecords := scopeLogs["logRecords"].([]any)
	if len(logRecords) != 1 {
		t.Fatalf("expected 1 logRecord, got %d", len(logRecords))
	}
	rec := logRecords[0].(map[string]any)
	if rec["severityText"] != "WARN" {
		t.Fatalf("expected severityText WARN, got %v", rec["severityText"])
	}
	if rec["body"].(map[string]any)["stringValue"] != "WAF blocked request" {
		t.Fatalf("unexpected body: %#v", rec["body"])
	}
	mu.Unlock()

	samples := []model.MetricSample{
		{
			Name:      "cloudflare_zone_requests_total",
			Help:      "Total edge requests",
			Type:      model.MetricCounter,
			Labels:    map[string]string{"zone": "example.com", "edge_status": "200"},
			Value:     42,
			Timestamp: ts,
		},
		{
			Name:      "cloudflare_tunnel_up",
			Help:      "Tunnel health",
			Type:      model.MetricGauge,
			Labels:    map[string]string{"tunnel_name": "prod"},
			Value:     1,
			Timestamp: ts,
		},
	}

	if err := sink.WriteMetrics(context.Background(), samples); err != nil {
		t.Fatalf("WriteMetrics error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	resMetrics, ok := gotMetricsBody["resourceMetrics"].([]any)
	if !ok || len(resMetrics) != 1 {
		t.Fatalf("expected 1 resourceMetrics entry, got %#v", gotMetricsBody["resourceMetrics"])
	}
	scopeMetrics := resMetrics[0].(map[string]any)["scopeMetrics"].([]any)[0].(map[string]any)
	metricsList := scopeMetrics["metrics"].([]any)
	if len(metricsList) != 2 {
		t.Fatalf("expected 2 metrics, got %d", len(metricsList))
	}
	// Sorted alphabetically: cloudflare_tunnel_up (gauge), cloudflare_zone_requests_total (sum)
	m0 := metricsList[0].(map[string]any)
	if m0["name"] != "cloudflare_tunnel_up" || m0["gauge"] == nil {
		t.Fatalf("expected gauge cloudflare_tunnel_up, got %#v", m0)
	}
	m1 := metricsList[1].(map[string]any)
	if m1["name"] != "cloudflare_zone_requests_total" || m1["sum"] == nil {
		t.Fatalf("expected sum cloudflare_zone_requests_total, got %#v", m1)
	}
	sumObj := m1["sum"].(map[string]any)
	if sumObj["isMonotonic"] != true {
		t.Fatalf("expected isMonotonic=true, got %#v", sumObj)
	}
}

func TestLokiSink_GroupingChronologicalSortAndLineFormat(t *testing.T) {
	var (
		gotPath     string
		gotTenantID string
		gotReq      lokiPushRequest
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotTenantID = r.Header.Get("X-Scope-OrgID")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if err := json.Unmarshal(body, &gotReq); err != nil {
			t.Errorf("unmarshal loki push request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	sink := NewLokiSink(config.LokiSinkConfig{
		Enabled:  true,
		Endpoint: srv.URL,
		Labels:   map[string]string{"job": "cloudflare", "env": "prod"},
		TenantID: "tenant-1",
	}, srv.Client())

	t1 := time.Date(2026, 11, 20, 12, 0, 1, 0, time.UTC)
	t2 := time.Date(2026, 11, 20, 12, 0, 2, 0, time.UTC)
	t3 := time.Date(2026, 11, 20, 12, 0, 3, 0, time.UTC)

	// Intentionally out-of-order timestamps in firewall stream + separate account-level access stream (no zone)
	events := []model.LogEvent{
		{
			Timestamp: t3,
			Dataset:   "firewall",
			Zone:      "example.com",
			RayID:     "3333333333333333",
			Severity:  "warn",
			Message:   "third",
			Attributes: map[string]any{
				"client.ip":       "198.51.100.3",
				"security.action": "block",
			},
		},
		{
			Timestamp: t2,
			Dataset:   "access",
			RayID:     "2222222222222222",
			Severity:  "info",
			Message:   "login",
			Attributes: map[string]any{
				"user.email": "alice@example.com",
			},
		},
		{
			Timestamp: t1,
			Dataset:   "firewall",
			Zone:      "example.com",
			RayID:     "1111111111111111",
			Severity:  "warn",
			Message:   "first",
			Attributes: map[string]any{
				"client.ip":       "198.51.100.1",
				"security.action": "managed_challenge",
			},
		},
	}

	if err := sink.WriteLogs(context.Background(), events); err != nil {
		t.Fatalf("WriteLogs error: %v", err)
	}

	if gotPath != "/loki/api/v1/push" {
		t.Fatalf("expected path /loki/api/v1/push, got %q", gotPath)
	}
	if gotTenantID != "tenant-1" {
		t.Fatalf("expected X-Scope-OrgID=tenant-1, got %q", gotTenantID)
	}
	if len(gotReq.Streams) != 2 {
		t.Fatalf("expected 2 streams, got %d: %#v", len(gotReq.Streams), gotReq.Streams)
	}

	// Stream 0: dataset=access (no zone label)
	accessStream := gotReq.Streams[0]
	if accessStream.Stream["dataset"] != "access" || accessStream.Stream["job"] != "cloudflare" || accessStream.Stream["env"] != "prod" {
		t.Fatalf("unexpected access stream labels: %#v", accessStream.Stream)
	}
	if _, hasZone := accessStream.Stream["zone"]; hasZone {
		t.Fatalf("expected no zone label on account-level access stream, got %#v", accessStream.Stream)
	}

	// Stream 1: dataset=firewall, zone=example.com, sorted t1 then t3
	fwStream := gotReq.Streams[1]
	if fwStream.Stream["dataset"] != "firewall" || fwStream.Stream["zone"] != "example.com" {
		t.Fatalf("unexpected firewall stream labels: %#v", fwStream.Stream)
	}
	if len(fwStream.Values) != 2 {
		t.Fatalf("expected 2 firewall entries, got %d", len(fwStream.Values))
	}
	if fwStream.Values[0][0] >= fwStream.Values[1][0] {
		t.Fatalf("expected chronological sort, got %s then %s", fwStream.Values[0][0], fwStream.Values[1][0])
	}

	// Verify compact JSON line with flattened attributes
	var lineObj map[string]any
	if err := json.Unmarshal([]byte(fwStream.Values[0][1]), &lineObj); err != nil {
		t.Fatalf("unmarshal log line: %v", err)
	}
	if lineObj["message"] != "first" || lineObj["ray_id"] != "1111111111111111" || lineObj["client.ip"] != "198.51.100.1" {
		t.Fatalf("unexpected flattened log line: %#v", lineObj)
	}
	if _, hasNestedAttrs := lineObj["attributes"]; hasNestedAttrs {
		t.Fatalf("expected flattened attributes, not nested 'attributes' object: %#v", lineObj)
	}
}

func TestPrometheusSink_ExpositionAndHealthz(t *testing.T) {
	sink := NewPrometheusSink(config.PrometheusSinkConfig{
		Enabled:    true,
		ListenAddr: "127.0.0.1:0",
		Path:       "/metrics",
	})

	err := sink.WriteMetrics(context.Background(), []model.MetricSample{
		{
			Name:   "cloudflare_zone_requests_total",
			Help:   "Total edge requests",
			Type:   model.MetricCounter,
			Labels: map[string]string{"zone": "example.com", "host": `app\"1`},
			Value:  10,
		},
		{
			Name:   "cloudflare_zone_requests_total",
			Help:   "Total edge requests",
			Type:   model.MetricCounter,
			Labels: map[string]string{"zone": "example.com", "host": `app\"1`},
			Value:  5,
		},
		{
			Name:   "cloudflare_tunnel_up",
			Help:   "Tunnel health (1=healthy)",
			Type:   model.MetricGauge,
			Labels: map[string]string{"tunnel_name": "edge-1"},
			Value:  1,
		},
		{
			Name:   "cloudflare_tunnel_up",
			Help:   "Tunnel health (1=healthy)",
			Type:   model.MetricGauge,
			Labels: map[string]string{"tunnel_name": "edge-1"},
			Value:  0,
		},
	})
	if err != nil {
		t.Fatalf("WriteMetrics error: %v", err)
	}

	sink.RecordPollResult("firewall_events", nil)
	sink.RecordPollResult("audit_logs", errors.New("rate limited"))

	ts := httptest.NewServer(sink.Handler())
	defer ts.Close()

	// Check /healthz
	hResp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz error: %v", err)
	}
	defer hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", hResp.StatusCode)
	}

	// Check /metrics
	mResp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics error: %v", err)
	}
	defer mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", mResp.StatusCode)
	}
	if ct := mResp.Header.Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}

	bodyBytes, err := io.ReadAll(mResp.Body)
	if err != nil {
		t.Fatalf("read /metrics body: %v", err)
	}
	body := string(bodyBytes)

	expectedSubstrings := []string{
		"# HELP cloudflare_zone_requests_total Total edge requests",
		"# TYPE cloudflare_zone_requests_total counter",
		`cloudflare_zone_requests_total{host="app\\\"1",zone="example.com"} 15`,
		"# HELP cloudflare_tunnel_up Tunnel health (1=healthy)",
		"# TYPE cloudflare_tunnel_up gauge",
		`cloudflare_tunnel_up{tunnel_name="edge-1"} 0`,
		"# TYPE cloudflare_telemetry_last_success_timestamp_seconds gauge",
		`cloudflare_telemetry_last_success_timestamp_seconds{source="firewall_events"} `,
		"# TYPE cloudflare_telemetry_poll_errors_total counter",
		`cloudflare_telemetry_poll_errors_total{source="audit_logs"} 1`,
		`cloudflare_telemetry_poll_errors_total{source="firewall_events"} 0`,
	}
	for _, want := range expectedSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q\nfull output:\n%s", want, body)
		}
	}

	// Verify Start and Shutdown lifecycle
	ctx := context.Background()
	if err := sink.Start(ctx); err != nil {
		t.Fatalf("Start error: %v", err)
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := sink.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown error: %v", err)
	}
}

func TestStdoutSink_NDJSON(t *testing.T) {
	var buf bytes.Buffer
	sink := NewStdoutSink(&buf)

	ts := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	events := []model.LogEvent{
		{Timestamp: ts, Dataset: "firewall", RayID: "aaa", Message: "event 1"},
		{Timestamp: ts, Dataset: "access", RayID: "bbb", Message: "event 2"},
	}

	if err := sink.WriteLogs(context.Background(), events); err != nil {
		t.Fatalf("WriteLogs error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON lines, got %d: %q", len(lines), buf.String())
	}

	var e1, e2 model.LogEvent
	if err := json.Unmarshal([]byte(lines[0]), &e1); err != nil {
		t.Fatalf("unmarshal line 1: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &e2); err != nil {
		t.Fatalf("unmarshal line 2: %v", err)
	}
	if e1.RayID != "aaa" || e2.RayID != "bbb" {
		t.Fatalf("unexpected decoded events: %+v, %+v", e1, e2)
	}
}

type stubLogSink struct {
	name  string
	err   error
	count int
}

func (s *stubLogSink) Name() string { return s.name }
func (s *stubLogSink) WriteLogs(_ context.Context, events []model.LogEvent) error {
	s.count += len(events)
	return s.err
}

type stubMetricSink struct {
	name  string
	err   error
	count int
}

func (s *stubMetricSink) Name() string { return s.name }
func (s *stubMetricSink) WriteMetrics(_ context.Context, samples []model.MetricSample) error {
	s.count += len(samples)
	return s.err
}

func TestFanout_AggregatesErrorsAndFansOutAll(t *testing.T) {
	l1 := &stubLogSink{name: "l1", err: errors.New("boom")}
	l2 := &stubLogSink{name: "l2"}
	m1 := &stubMetricSink{name: "m1", err: errors.New("fail")}
	m2 := &stubMetricSink{name: "m2"}

	f := NewFanout([]LogSink{l1, l2}, []MetricSink{m1, m2})

	err := f.WriteLogs(context.Background(), []model.LogEvent{{Dataset: "firewall"}})
	if err == nil || !strings.Contains(err.Error(), "l1") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected aggregated log error mentioning l1, got %v", err)
	}
	if l1.count != 1 || l2.count != 1 {
		t.Fatalf("expected both log sinks to receive event, got l1=%d l2=%d", l1.count, l2.count)
	}

	err = f.WriteMetrics(context.Background(), []model.MetricSample{{Name: "m", Value: 1}})
	if err == nil || !strings.Contains(err.Error(), "m1") || !strings.Contains(err.Error(), "fail") {
		t.Fatalf("expected aggregated metric error mentioning m1, got %v", err)
	}
	if m1.count != 1 || m2.count != 1 {
		t.Fatalf("expected both metric sinks to receive sample, got m1=%d m2=%d", m1.count, m2.count)
	}
}

func TestLokiSink_BatchingAndRetry503(t *testing.T) {
	var (
		mu          sync.Mutex
		batchSizes  []int
		reqAttempts atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqAttempts.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		// Fail the first two attempts with 503 to verify retry recovery on attempt 3.
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("ingester temporarily unavailable"))
			return
		}
		var push lokiPushRequest
		if err := json.Unmarshal(body, &push); err != nil {
			t.Errorf("unmarshal loki push: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		count := 0
		for _, st := range push.Streams {
			count += len(st.Values)
		}
		mu.Lock()
		batchSizes = append(batchSizes, count)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	sink := NewLokiSink(config.LokiSinkConfig{
		Enabled:  true,
		Endpoint: srv.URL,
	}, srv.Client())
	sink.retryBaseDelay = time.Millisecond

	base := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	events := make([]model.LogEvent, 1100)
	for i := range events {
		events[i] = model.LogEvent{
			Timestamp: base.Add(time.Duration(i) * time.Millisecond),
			Dataset:   "firewall",
			Zone:      "example.com",
			Message:   fmt.Sprintf("ev-%d", i),
		}
	}

	if err := sink.WriteLogs(context.Background(), events); err != nil {
		t.Fatalf("WriteLogs error: %v", err)
	}

	if got := reqAttempts.Load(); got != 5 {
		t.Fatalf("expected 5 total HTTP requests (2 retries + 3 batches), got %d", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(batchSizes) != 3 || batchSizes[0] != 500 || batchSizes[1] != 500 || batchSizes[2] != 100 {
		t.Fatalf("expected batch sizes [500 500 100], got %v", batchSizes)
	}
}

func TestOTLPSink_BatchingAndRetry429(t *testing.T) {
	var (
		mu              sync.Mutex
		logBatchSizes   []int
		logAttempts     atomic.Int32
		metricsAttempts atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		switch r.URL.Path {
		case "/v1/logs":
			n := logAttempts.Add(1)
			if n <= 2 {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte("rate limited"))
				return
			}
			var req otlpLogsRequest
			if err := json.Unmarshal(body, &req); err != nil {
				t.Errorf("unmarshal otlp logs: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			count := len(req.ResourceLogs[0].ScopeLogs[0].LogRecords)
			mu.Lock()
			logBatchSizes = append(logBatchSizes, count)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case "/v1/metrics":
			n := metricsAttempts.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte("rate limited"))
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	sink := NewOTLPSink(config.OTLPSinkConfig{
		Enabled:         true,
		LogsEndpoint:    srv.URL + "/v1/logs",
		MetricsEndpoint: srv.URL + "/v1/metrics",
	}, srv.Client())
	sink.retryBaseDelay = time.Millisecond

	base := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	events := make([]model.LogEvent, 1050)
	for i := range events {
		events[i] = model.LogEvent{
			Timestamp: base.Add(time.Duration(i) * time.Millisecond),
			Dataset:   "audit",
			Message:   fmt.Sprintf("audit-%d", i),
		}
	}

	if err := sink.WriteLogs(context.Background(), events); err != nil {
		t.Fatalf("WriteLogs error: %v", err)
	}
	if got := logAttempts.Load(); got != 5 {
		t.Fatalf("expected 5 total log requests (2 retries + 3 batches), got %d", got)
	}
	mu.Lock()
	if len(logBatchSizes) != 3 || logBatchSizes[0] != 500 || logBatchSizes[1] != 500 || logBatchSizes[2] != 50 {
		t.Fatalf("expected log batch sizes [500 500 50], got %v", logBatchSizes)
	}
	mu.Unlock()

	err := sink.WriteMetrics(context.Background(), []model.MetricSample{
		{Name: "cloudflare_tunnel_up", Type: model.MetricGauge, Value: 1, Timestamp: base},
	})
	if err != nil {
		t.Fatalf("WriteMetrics error: %v", err)
	}
	if got := metricsAttempts.Load(); got != 2 {
		t.Fatalf("expected 2 metrics attempts (1 retry + success), got %d", got)
	}
}

func TestPrometheusSink_HealthzAndBuildInfo(t *testing.T) {
	sink := NewPrometheusSink(config.PrometheusSinkConfig{
		Enabled:    true,
		ListenAddr: "127.0.0.1:0",
		Path:       "/metrics",
	})

	// Default build info gauge should exist immediately.
	if rendered := sink.Render(); !strings.Contains(rendered, `cloudflare_telemetry_info{version="unknown"} 1`) {
		t.Fatalf("expected default cloudflare_telemetry_info gauge, got:\n%s", rendered)
	}

	sink.SetBuildInfo("v0.2.0")
	rendered := sink.Render()
	if !strings.Contains(rendered, `cloudflare_telemetry_info{version="v0.2.0"} 1`) {
		t.Fatalf("expected updated cloudflare_telemetry_info gauge, got:\n%s", rendered)
	}
	if strings.Contains(rendered, `version="unknown"`) {
		t.Fatalf("expected previous build info series to be replaced, got:\n%s", rendered)
	}

	ts := httptest.NewServer(sink.Handler())
	defer ts.Close()

	checkHealthz := func(wantCode int, wantStatus string) {
		t.Helper()
		resp, err := http.Get(ts.URL + "/healthz")
		if err != nil {
			t.Fatalf("GET /healthz: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != wantCode {
			t.Fatalf("GET /healthz status = %d, want %d", resp.StatusCode, wantCode)
		}
		var payload healthzResponse
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			t.Fatalf("decode /healthz JSON: %v", err)
		}
		if payload.Status != wantStatus {
			t.Fatalf("GET /healthz JSON status = %q, want %q", payload.Status, wantStatus)
		}
	}

	// 1. Initial startup (no polls yet) -> 200 OK.
	checkHealthz(http.StatusOK, "ok")

	// 2. Single source fails (zero successes, errors > 0) -> 503 Service Unavailable.
	sink.RecordPollResult("firewall_events", errors.New("upstream 502"))
	checkHealthz(http.StatusServiceUnavailable, "unhealthy")

	// 3. Second source succeeds -> 200 OK.
	sink.RecordPollResult("audit_logs", nil)
	checkHealthz(http.StatusOK, "ok")

	// 4. All tracked sources now have latest poll in error -> 503 Service Unavailable.
	sink.RecordPollResult("audit_logs", errors.New("timeout"))
	checkHealthz(http.StatusServiceUnavailable, "unhealthy")

	// 5. One source recovers -> 200 OK.
	sink.RecordPollResult("firewall_events", nil)
	checkHealthz(http.StatusOK, "ok")
}

func TestFanout_DeliveryObserver(t *testing.T) {
	l1 := &stubLogSink{name: "loki"}
	l2 := &stubLogSink{name: "syslog", err: errors.New("connection refused")}

	type obsCall struct {
		sink   string
		events int
		dur    time.Duration
		err    error
	}
	var calls []obsCall

	f := NewFanout([]LogSink{l1, l2}, nil)
	f.SetDeliveryObserver(func(sinkName string, eventCount int, duration time.Duration, err error) {
		calls = append(calls, obsCall{sink: sinkName, events: eventCount, dur: duration, err: err})
	})

	err := f.WriteLogs(context.Background(), []model.LogEvent{
		{Dataset: "firewall", Message: "ev1"},
		{Dataset: "firewall", Message: "ev2"},
	})
	if err == nil {
		t.Fatal("expected error from failing sink")
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 observer calls, got %d", len(calls))
	}
	if calls[0].sink != "loki" || calls[0].events != 2 || calls[0].err != nil {
		t.Errorf("unexpected call[0]: %+v", calls[0])
	}
	if calls[1].sink != "syslog" || calls[1].events != 2 || calls[1].err == nil {
		t.Errorf("unexpected call[1]: %+v", calls[1])
	}
}

func TestPrometheusSink_RecordSourcePollAndSinkDelivery(t *testing.T) {
	sink := NewPrometheusSink(config.PrometheusSinkConfig{
		Enabled:    true,
		ListenAddr: "127.0.0.1:0",
		Path:       "/metrics",
	})

	sink.RecordSourcePoll("firewall_events", 12, 250*time.Millisecond, nil)
	sink.RecordSourcePoll("firewall_events", 8, 500*time.Millisecond, nil)
	sink.RecordSourcePoll("audit_logs", 0, 1500*time.Millisecond, errors.New("429"))

	sink.RecordSinkDelivery("loki", 20, nil)
	sink.RecordSinkDelivery("syslog", 5, errors.New("timeout"))
	sink.RecordSinkDelivery("syslog", 3, errors.New("timeout"))

	rendered := sink.Render()
	for _, want := range []string{
		"# TYPE cloudflare_telemetry_source_events_total counter",
		`cloudflare_telemetry_source_events_total{source="firewall_events"} 20`,
		`cloudflare_telemetry_source_events_total{source="audit_logs"} 0`,
		"# TYPE cloudflare_telemetry_poll_duration_seconds gauge",
		`cloudflare_telemetry_poll_duration_seconds{source="firewall_events"} 0.5`,
		`cloudflare_telemetry_poll_duration_seconds{source="audit_logs"} 1.5`,
		"# TYPE cloudflare_telemetry_sink_events_total counter",
		`cloudflare_telemetry_sink_events_total{sink="loki",status="ok"} 20`,
		`cloudflare_telemetry_sink_events_total{sink="syslog",status="error"} 8`,
		`cloudflare_telemetry_poll_errors_total{source="audit_logs"} 1`,
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("metrics output missing %q\nfull output:\n%s", want, rendered)
		}
	}
}

func TestPrometheusSink_ClearsStaleGaugeLabelsPerWrite(t *testing.T) {
	sink := NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	sink.SetBuildInfo("v0.1.0")
	sink.RecordSourcePoll("tunnel_status", 1, 50*time.Millisecond, nil)

	err := sink.WriteMetrics(context.Background(), []model.MetricSample{
		{
			Name:   "cloudflare_tunnel_connections",
			Help:   "Active connections.",
			Type:   model.MetricGauge,
			Labels: map[string]string{"account": "acc-1", "tunnel_name": "hurricane", "colo": "IAD", "client_version": "2026.2.0"},
			Value:  2,
		},
		{
			Name:   "cloudflare_tunnel_connections",
			Help:   "Active connections.",
			Type:   model.MetricGauge,
			Labels: map[string]string{"account": "acc-1", "tunnel_name": "hurricane", "colo": "EWR", "client_version": "2026.2.0"},
			Value:  1,
		},
		{
			Name:   "cloudflare_zone_requests_total",
			Help:   "Total requests.",
			Type:   model.MetricCounter,
			Labels: map[string]string{"zone": "example.com"},
			Value:  10,
		},
	})
	if err != nil {
		t.Fatalf("first WriteMetrics error: %v", err)
	}

	// Second write updates colo=IAD to a new client_version and drops EWR.
	err = sink.WriteMetrics(context.Background(), []model.MetricSample{
		{
			Name:   "cloudflare_tunnel_connections",
			Help:   "Active connections.",
			Type:   model.MetricGauge,
			Labels: map[string]string{"account": "acc-1", "tunnel_name": "hurricane", "colo": "IAD", "client_version": "2026.3.0"},
			Value:  4,
		},
		{
			Name:   "cloudflare_zone_requests_total",
			Help:   "Total requests.",
			Type:   model.MetricCounter,
			Labels: map[string]string{"zone": "example.com"},
			Value:  5,
		},
	})
	if err != nil {
		t.Fatalf("second WriteMetrics error: %v", err)
	}

	rendered := sink.Render()
	if strings.Contains(rendered, `colo="EWR"`) || strings.Contains(rendered, `client_version="2026.2.0"`) {
		t.Fatalf("stale gauge series remained after WriteMetrics:\n%s", rendered)
	}
	for _, want := range []string{
		`cloudflare_tunnel_connections{account="acc-1",client_version="2026.3.0",colo="IAD",tunnel_name="hurricane"} 4`,
		`cloudflare_zone_requests_total{zone="example.com"} 15`,
		`cloudflare_telemetry_info{version="v0.1.0"} 1`,
		`cloudflare_telemetry_poll_duration_seconds{source="tunnel_status"} 0.05`,
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered output missing %q\ngot:\n%s", want, rendered)
		}
	}
}

func TestPrometheusSink_WriteMetricsSameGaugeMultipleSeriesInOneCall(t *testing.T) {
	sink := NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	err := sink.WriteMetrics(context.Background(), []model.MetricSample{
		{
			Name:   "cloudflare_tunnel_connections",
			Type:   model.MetricGauge,
			Labels: map[string]string{"tunnel_name": "hurricane", "colo": "IAD"},
			Value:  2,
		},
		{
			Name:   "cloudflare_tunnel_connections",
			Type:   model.MetricGauge,
			Labels: map[string]string{"tunnel_name": "hurricane", "colo": "EWR"},
			Value:  3,
		},
		{
			Name:   "cloudflare_tunnel_up",
			Type:   model.MetricGauge,
			Labels: map[string]string{"tunnel_name": "hurricane"},
			Value:  1,
		},
		{
			Name:   "cloudflare_tunnel_up",
			Type:   model.MetricGauge,
			Labels: map[string]string{"tunnel_name": "hurricane"},
			Value:  0,
		},
	})
	if err != nil {
		t.Fatalf("WriteMetrics error: %v", err)
	}

	rendered := sink.Render()
	for _, want := range []string{
		`cloudflare_tunnel_connections{colo="IAD",tunnel_name="hurricane"} 2`,
		`cloudflare_tunnel_connections{colo="EWR",tunnel_name="hurricane"} 3`,
		`cloudflare_tunnel_up{tunnel_name="hurricane"} 0`,
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered output missing %q\ngot:\n%s", want, rendered)
		}
	}
}

func TestPrometheusSink_WriteSourceMetricsClearsOmittedGauges(t *testing.T) {
	sink := NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	sink.SetBuildInfo("v0.1.0")
	ctx := context.Background()

	if err := sink.WriteSourceMetrics(ctx, "other_source", []model.MetricSample{
		{Name: "other_gauge", Type: model.MetricGauge, Labels: map[string]string{"k": "v"}, Value: 7},
	}); err != nil {
		t.Fatalf("other_source WriteSourceMetrics error: %v", err)
	}

	if err := sink.WriteSourceMetrics(ctx, "tunnel_status", []model.MetricSample{
		{Name: "cloudflare_tunnel_up", Type: model.MetricGauge, Labels: map[string]string{"tunnel_name": "hurricane"}, Value: 1},
		{Name: "cloudflare_tunnel_connections", Type: model.MetricGauge, Labels: map[string]string{"tunnel_name": "hurricane", "colo": "IAD"}, Value: 2},
	}); err != nil {
		t.Fatalf("tunnel_status poll 1 error: %v", err)
	}

	// Poll 2: 0 connections (cloudflare_tunnel_connections omitted).
	if err := sink.WriteSourceMetrics(ctx, "tunnel_status", []model.MetricSample{
		{Name: "cloudflare_tunnel_up", Type: model.MetricGauge, Labels: map[string]string{"tunnel_name": "hurricane"}, Value: 0},
	}); err != nil {
		t.Fatalf("tunnel_status poll 2 error: %v", err)
	}
	rendered := sink.Render()
	if strings.Contains(rendered, "cloudflare_tunnel_connections") {
		t.Fatalf("expected omitted cloudflare_tunnel_connections to vanish from Render:\n%s", rendered)
	}
	if !strings.Contains(rendered, `cloudflare_tunnel_up{tunnel_name="hurricane"} 0`) {
		t.Fatalf("expected cloudflare_tunnel_up=0:\n%s", rendered)
	}

	// Poll 3: 0 tunnels (zero samples).
	if err := sink.WriteSourceMetrics(ctx, "tunnel_status", nil); err != nil {
		t.Fatalf("tunnel_status poll 3 error: %v", err)
	}
	rendered = sink.Render()
	if strings.Contains(rendered, "cloudflare_tunnel_up") {
		t.Fatalf("expected cloudflare_tunnel_up to vanish on zero-sample poll:\n%s", rendered)
	}
	if !strings.Contains(rendered, `other_gauge{k="v"} 7`) || !strings.Contains(rendered, `cloudflare_telemetry_info{version="v0.1.0"} 1`) {
		t.Fatalf("unrelated gauges were unexpectedly cleared:\n%s", rendered)
	}
}

func TestFanout_WriteSourceMetrics(t *testing.T) {
	prom := NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	plain := &stubMetricSink{name: "plain"}
	failing := &stubMetricSink{name: "failing", err: errors.New("push failed")}

	f := NewFanout(nil, []MetricSink{prom, plain, failing})
	ctx := context.Background()

	// Seed a gauge from tunnel_status (failing returns error, prom records it).
	err := f.WriteSourceMetrics(ctx, "tunnel_status", []model.MetricSample{
		{Name: "cloudflare_tunnel_up", Type: model.MetricGauge, Labels: map[string]string{"tunnel_name": "hurricane"}, Value: 1},
	})
	if err == nil || !strings.Contains(err.Error(), "failing") {
		t.Fatalf("expected aggregated error from failing sink, got %v", err)
	}
	if plain.count != 1 {
		t.Fatalf("plain sink count = %d, want 1", plain.count)
	}

	// Zero-sample WriteSourceMetrics must clear prom without calling plain/failing WriteMetrics.
	failing.err = nil
	plainCountBefore := plain.count
	err = f.WriteSourceMetrics(ctx, "tunnel_status", nil)
	if err != nil {
		t.Fatalf("unexpected error on empty WriteSourceMetrics: %v", err)
	}
	if plain.count != plainCountBefore {
		t.Fatalf("expected plain MetricSink not to be called on 0 samples, count %d -> %d", plainCountBefore, plain.count)
	}
	if strings.Contains(prom.Render(), "cloudflare_tunnel_up") {
		t.Fatalf("expected prom gauge to be cleared:\n%s", prom.Render())
	}
}

func TestPrometheusSink_ConcurrentWriteSourceMetricsAndRender(t *testing.T) {
	sink := NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	ctx := context.Background()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if j%2 == 0 {
					_ = sink.WriteSourceMetrics(ctx, "tunnel_status", []model.MetricSample{
						{Name: "cloudflare_tunnel_up", Type: model.MetricGauge, Labels: map[string]string{"tunnel_name": "h"}, Value: 1},
						{Name: "cloudflare_tunnel_connections", Type: model.MetricGauge, Labels: map[string]string{"colo": fmt.Sprintf("C%d", j%3)}, Value: float64(id + 1)},
					})
				} else {
					_ = sink.WriteSourceMetrics(ctx, "tunnel_status", nil)
				}
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = sink.Render()
			}
		}()
	}
	wg.Wait()
}
