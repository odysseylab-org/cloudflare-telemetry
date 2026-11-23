package sinks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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
