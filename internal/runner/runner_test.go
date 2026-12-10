package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/health"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/httpclient"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/sinks"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/sources"
)

func isSourceHealthy(r *Runner, name string) bool {
	for _, u := range r.health.UnhealthySources() {
		if u == name {
			return false
		}
	}
	return true
}

type capturedLokiPush struct {
	Streams []struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	} `json:"streams"`
}

func TestRunnerEndToEnd(t *testing.T) {
	var (
		discoverCalls   atomic.Int32
		probeCalls      atomic.Int32
		http1mDataCalls atomic.Int32
	)

	// Mock Cloudflare REST + GraphQL API server.
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			discoverCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{
					{
						"id":   "zone-free-1",
						"name": "example.com",
						"plan": map[string]any{"name": "Free Website"},
					},
				},
			})
			return

		case r.Method == http.MethodPost && r.URL.Path == "/graphql":
			var req struct {
				Query     string         `json:"query"`
				Variables map[string]any `json:"variables"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			switch {
			case strings.Contains(req.Query, "settings"):
				probeCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"viewer": map[string]any{
							"zones": []map[string]any{
								{
									"settings": map[string]any{
										"firewallEventsAdaptive":     map[string]any{"enabled": true},
										"httpRequestsAdaptiveGroups": map[string]any{"enabled": true},
										"httpRequests1mGroups":       map[string]any{"enabled": false},
										"dnsAnalyticsAdaptiveGroups": map[string]any{"enabled": false},
									},
								},
							},
						},
					},
				})
				return

			case strings.Contains(req.Query, "httpRequests1mGroups"):
				http1mDataCalls.Add(1)
				http.Error(w, "http_1m should have been skipped", http.StatusForbidden)
				return

			case strings.Contains(req.Query, "firewallEventsAdaptive"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"viewer": map[string]any{
							"zones": []map[string]any{
								{
									"firewallEventsAdaptive": []map[string]any{
										{
											"action":                      "block",
											"clientAsn":                   "13335",
											"clientCountryName":           "US",
											"clientIP":                    "203.0.113.42",
											"clientRequestHTTPHost":       "app.example.com",
											"clientRequestHTTPMethodName": "GET",
											"clientRequestPath":           "/secret",
											"datetime":                    time.Now().UTC().Add(-30 * time.Second).Format(time.RFC3339),
											"rayName":                     "AABBCCDD11223344-IAD",
											"ruleId":                      "rule-e2e",
											"source":                      "firewallCustom",
											"userAgent":                   "scanner/1.0",
										},
									},
								},
							},
						},
					},
				})
				return

			case strings.Contains(req.Query, "httpRequestsAdaptiveGroups"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"viewer": map[string]any{
							"zones": []map[string]any{
								{
									"httpRequestsAdaptiveGroups": []map[string]any{
										{
											"count": 17,
											"dimensions": map[string]any{
												"clientRequestHTTPHost": "app.example.com",
												"clientCountryName":     "US",
												"edgeResponseStatus":    200,
												"originResponseStatus":  200,
												"securityAction":        "",
											},
										},
									},
								},
							},
						},
					},
				})
				return
			}
		}

		http.Error(w, "unexpected request: "+r.Method+" "+r.URL.Path, http.StatusNotFound)
	}))
	defer cfSrv.Close()

	// Mock Loki push server.
	var (
		lokiMu     sync.Mutex
		lokiPushes []capturedLokiPush
	)
	lokiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/loki/api/v1/push" {
			http.Error(w, "unexpected loki path", http.StatusNotFound)
			return
		}
		var push capturedLokiPush
		if err := json.NewDecoder(r.Body).Decode(&push); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		lokiMu.Lock()
		lokiPushes = append(lokiPushes, push)
		lokiMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer lokiSrv.Close()

	cfg := &config.Config{
		Cloudflare: config.CloudflareConfig{
			APIToken: "test-token",
			BaseURL:  cfSrv.URL,
			Timeout:  5 * time.Second,
			// Zones intentionally left empty to exercise auto-discovery.
		},
		Sources: config.SourcesConfig{
			FirewallEvents: config.FirewallEventsSourceConfig{
				Enabled:         true,
				Interval:        time.Hour,
				InitialLookback: time.Hour,
				Limit:           100,
			},
			HTTPGroups: config.HTTPGroupsSourceConfig{
				Enabled:    true,
				Interval:   2 * time.Minute,
				Lag:        2 * time.Minute,
				Limit:      100,
				Dimensions: config.DefaultHTTPDimensions,
			},
			HTTP1m: config.WindowSourceConfig{
				Enabled:  true,
				Interval: 2 * time.Minute,
				Lag:      2 * time.Minute,
			},
		},
	}

	client := cloudflare.NewClient(cfSrv.URL, "test-token", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	lokiSink := sinks.NewLokiSink(config.LokiSinkConfig{
		Enabled:  true,
		Endpoint: lokiSrv.URL,
		Labels:   map[string]string{"job": "cloudflare"},
	}, lokiSrv.Client())
	promSink := sinks.NewPrometheusSink(config.PrometheusSinkConfig{
		Enabled:    true,
		ListenAddr: "127.0.0.1:0",
		Path:       "/metrics",
	})
	fanout := sinks.NewFanout([]sinks.LogSink{lokiSink}, []sinks.MetricSink{promSink})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	r := New(cfg, client, store, fanout, promSink, logger)
	r.jitterFn = func(string, time.Duration) time.Duration { return 0 }
	r.discoveryBaseDelay = 0

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- r.Run(ctx)
	}()

	// Wait until both initial polls have dispatched to Loki and PrometheusSink.
	deadline := time.Now().Add(5 * time.Second)
	for {
		lokiMu.Lock()
		gotLoki := len(lokiPushes) > 0
		lokiMu.Unlock()

		rendered := promSink.Render()
		gotProm := strings.Contains(rendered, "cloudflare_zone_waf_events_total") &&
			strings.Contains(rendered, "cloudflare_zone_requests_total") &&
			strings.Contains(rendered, `cloudflare_telemetry_last_success_timestamp_seconds{source="firewall_events"}`) &&
			strings.Contains(rendered, `cloudflare_telemetry_last_success_timestamp_seconds{source="http_groups"}`)

		if gotLoki && gotProm {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for initial polls (gotLoki=%v, prom=\n%s)", gotLoki, rendered)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Trigger graceful shutdown and verify clean exit.
	cancel()
	select {
	case err := <-runErrCh:
		if err != nil {
			t.Fatalf("Runner.Run returned error on shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Runner.Run graceful shutdown")
	}

	// Verify zone discovery ran once.
	if discoverCalls.Load() != 1 {
		t.Errorf("DiscoverZones calls = %d, want 1", discoverCalls.Load())
	}
	// Verify capability probe ran once and http_1m was skipped without querying data.
	if probeCalls.Load() != 1 {
		t.Errorf("ProbeZoneCapabilities calls = %d, want 1", probeCalls.Load())
	}
	if http1mDataCalls.Load() != 0 {
		t.Errorf("http_1m data queries = %d, want 0 (plan-disabled dataset must be skipped)", http1mDataCalls.Load())
	}

	// Verify Loki received the firewall log event with expected stream labels and normalized ray_id.
	lokiMu.Lock()
	defer lokiMu.Unlock()
	var sawFirewallLog bool
	for _, push := range lokiPushes {
		for _, stream := range push.Streams {
			if stream.Stream["job"] == "cloudflare" &&
				stream.Stream["dataset"] == "firewall" &&
				stream.Stream["zone"] == "example.com" &&
				len(stream.Values) > 0 &&
				strings.Contains(stream.Values[0][1], "aabbccdd11223344") {
				sawFirewallLog = true
			}
		}
	}
	if !sawFirewallLog {
		t.Errorf("Loki did not receive expected firewall event: %+v", lokiPushes)
	}

	// Verify Prometheus exposition contains WAF + HTTP metrics, http_host label, zero poll errors, and no http_1m.
	rendered := promSink.Render()
	for _, want := range []string{
		`cloudflare_zone_waf_events_total{action="block",country="US",http_host="app.example.com",source="firewallCustom",zone="example.com"} 1`,
		`cloudflare_zone_requests_total{country="US",edge_status="200",http_host="app.example.com",reached_origin="true",security_action="",zone="example.com"} 17`,
		`cloudflare_telemetry_poll_errors_total{source="firewall_events"} 0`,
		`cloudflare_telemetry_poll_errors_total{source="http_groups"} 0`,
		`cloudflare_telemetry_source_events_total{source="firewall_events"} 1`,
		`cloudflare_telemetry_sink_events_total{sink="loki",status="ok"} 1`,
		`cloudflare_telemetry_poll_duration_seconds{source="firewall_events"}`,
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("Prometheus output missing %q\ngot:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "http_1m") || strings.Contains(rendered, "cloudflare_zone_requests_1m_total") {
		t.Errorf("Prometheus output unexpectedly contains skipped http_1m metrics:\n%s", rendered)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type mockLogSink struct {
	name string
	err  error
}

func (m *mockLogSink) Name() string { return m.name }
func (m *mockLogSink) WriteLogs(_ context.Context, _ []model.LogEvent) error {
	return m.err
}

func TestRunnerObservabilityAndHeartbeat(t *testing.T) {
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/accounts/acc-1/cfd_tunnel" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{
					{
						"id":          "tun-1",
						"name":        "hurricane",
						"status":      "healthy",
						"connections": []map[string]any{{"id": "c1", "colo_name": "IAD", "client_version": "2026.2.0"}},
					},
				},
			})
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer cfSrv.Close()

	cfg := &config.Config{
		Cloudflare: config.CloudflareConfig{
			APIToken:  "tok",
			AccountID: "acc-1",
			BaseURL:   cfSrv.URL,
			Timeout:   5 * time.Second,
			Zones:     []config.ZoneConfig{{ID: "z1", Name: "example.com"}},
		},
		Sources: config.SourcesConfig{
			TunnelStatus: config.IntervalSourceConfig{
				Enabled:  true,
				Interval: time.Hour,
			},
		},
		Logging: config.LoggingConfig{
			Level:             "info",
			Format:            "json",
			HeartbeatInterval: 30 * time.Millisecond,
		},
	}

	var logBuf syncBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	promSink := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	fanout := sinks.NewFanout(
		[]sinks.LogSink{
			&mockLogSink{name: "ok-sink"},
			&mockLogSink{name: "bad-sink", err: errors.New("dial tcp refused")},
		},
		[]sinks.MetricSink{promSink},
	)

	r := New(cfg, client, store, fanout, promSink, logger)
	r.jitterFn = func(string, time.Duration) time.Duration { return 0 }
	r.discoveryBaseDelay = 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- r.Run(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for {
		out := logBuf.String()
		if strings.Contains(out, `"msg":"system health heartbeat"`) &&
			strings.Contains(out, `"msg":"sink delivery succeeded"`) &&
			strings.Contains(out, `"msg":"sink delivery failed"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for heartbeat and delivery logs; got:\n%s", out)
		}
		time.Sleep(15 * time.Millisecond)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Run error: %v", err)
	}

	logs := logBuf.String()
	for _, want := range []string{
		`"msg":"source fetch succeeded"`,
		`"source":"tunnel_status"`,
		`"events_fetched":1`,
		`"metrics_fetched":2`,
		`"sink":"ok-sink"`,
		`"events_sent":1`,
		`"sink":"bad-sink"`,
		`"events_attempted":1`,
		`"status":"error"`,
		`"msg":"system health heartbeat"`,
		`"status":"degraded"`,
		`"sources_total":1`,
		`"sources_healthy":0`,
		`"events_ingested_total":1`,
		`"sink_deliveries_ok":1`,
		`"sink_deliveries_failed":1`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs missing %s\nfull logs:\n%s", want, logs)
		}
	}

	rendered := promSink.Render()
	for _, want := range []string{
		`cloudflare_telemetry_sink_events_total{sink="ok-sink",status="ok"} 1`,
		`cloudflare_telemetry_sink_events_total{sink="bad-sink",status="error"} 1`,
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("Prometheus output missing %q\ngot:\n%s", want, rendered)
		}
	}
}

type controllableLogSink struct {
	name   string
	mu     sync.Mutex
	err    error
	events []model.LogEvent
}

func (s *controllableLogSink) Name() string { return s.name }
func (s *controllableLogSink) WriteLogs(_ context.Context, events []model.LogEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.events = append(s.events, events...)
	return nil
}

type controllableMetricSink struct {
	name    string
	mu      sync.Mutex
	err     error
	samples []model.MetricSample
}

func (s *controllableMetricSink) Name() string { return s.name }
func (s *controllableMetricSink) WriteMetrics(_ context.Context, samples []model.MetricSample) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.samples = append(s.samples, samples...)
	return nil
}

type controllableCheckpointStore struct {
	mu      sync.Mutex
	items   map[string]time.Time
	failSet bool
}

func newControllableCheckpointStore() *controllableCheckpointStore {
	return &controllableCheckpointStore{items: make(map[string]time.Time)}
}

func (s *controllableCheckpointStore) Get(_ context.Context, key string) (time.Time, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts, ok := s.items[key]
	return ts, ok, nil
}

func (s *controllableCheckpointStore) Set(_ context.Context, key string, ts time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failSet {
		return errors.New("checkpoint write failed")
	}
	s.items[key] = ts
	return nil
}

func TestRunner_TunnelGaugeClearingAndErrorPreservation(t *testing.T) {
	var phase atomic.Int32
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/accounts/acc-1/cfd_tunnel" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		switch phase.Load() {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "tun-1", "name": "hurricane", "status": "healthy",
					"connections": []map[string]any{
						{"id": "c1", "colo_name": "IAD", "client_version": "2026.2.0"},
						{"id": "c2", "colo_name": "EWR", "client_version": "2026.2.0"},
					},
				}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "tun-1", "name": "hurricane", "status": "healthy",
					"connections": []map[string]any{
						{"id": "c3", "colo_name": "ORD", "client_version": "2026.3.0"},
					},
				}},
			})
		case 3:
			w.WriteHeader(http.StatusInternalServerError)
		case 4:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "tun-1", "name": "hurricane", "status": "down",
					"connections": []map[string]any{},
				}},
			})
		}
	}))
	defer cfSrv.Close()

	cfg := &config.Config{
		Cloudflare: config.CloudflareConfig{APIToken: "tok", AccountID: "acc-1", BaseURL: cfSrv.URL, Timeout: 5 * time.Second},
		Sources: config.SourcesConfig{
			TunnelStatus: config.IntervalSourceConfig{Enabled: true, Interval: time.Hour},
		},
	}
	client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	prom := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	fanout := sinks.NewFanout(nil, []sinks.MetricSink{prom})
	r := New(cfg, client, store, fanout, prom, slog.New(slog.NewTextHandler(io.Discard, nil)))
	src := sources.NewTunnelStatusSource(client, "acc-1", cfg.Sources.TunnelStatus, r.logger)
	ctx := context.Background()

	// Poll 1: IAD + EWR + tunnel_up=1
	phase.Store(1)
	r.pollOnce(ctx, src)
	out1 := prom.Render()
	if !strings.Contains(out1, `colo="IAD"`) || !strings.Contains(out1, `colo="EWR"`) || !strings.Contains(out1, `cloudflare_tunnel_up{account="acc-1",tunnel_name="hurricane"} 1`) {
		t.Fatalf("Poll 1 unexpected:\n%s", out1)
	}

	// Poll 2: ORD only; IAD & EWR cleared
	phase.Store(2)
	r.pollOnce(ctx, src)
	out2 := prom.Render()
	if strings.Contains(out2, `colo="IAD"`) || strings.Contains(out2, `colo="EWR"`) || !strings.Contains(out2, `colo="ORD"`) {
		t.Fatalf("Poll 2 expected only ORD:\n%s", out2)
	}

	// Poll 3: 500 error -> last-known ORD + tunnel_up=1 preserved, poll_errors_total=1
	phase.Store(3)
	r.pollOnce(ctx, src)
	out3 := prom.Render()
	if !strings.Contains(out3, `colo="ORD"`) || !strings.Contains(out3, `cloudflare_tunnel_up{account="acc-1",tunnel_name="hurricane"} 1`) ||
		!strings.Contains(out3, `cloudflare_telemetry_poll_errors_total{source="tunnel_status"} 1`) {
		t.Fatalf("Poll 3 expected preserved gauges + error count:\n%s", out3)
	}

	// Poll 4: status=down, connections=[] -> tunnel_up=0, cloudflare_tunnel_connections completely gone
	phase.Store(4)
	r.pollOnce(ctx, src)
	out4 := prom.Render()
	if strings.Contains(out4, "cloudflare_tunnel_connections") {
		t.Fatalf("Poll 4 expected cloudflare_tunnel_connections cleared:\n%s", out4)
	}
	if !strings.Contains(out4, `cloudflare_tunnel_up{account="acc-1",tunnel_name="hurricane"} 0`) {
		t.Fatalf("Poll 4 expected tunnel_up=0:\n%s", out4)
	}
}

func TestRunnerPollOnce_DefersCheckpointAndDedupeOnLogSinkFailure(t *testing.T) {
	evTime := time.Now().UTC().Add(-30 * time.Second).Format(time.RFC3339)
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
				"firewallEventsAdaptive": []map[string]any{{
					"action": "block", "clientCountryName": "US", "clientIP": "203.0.113.10",
					"clientRequestHTTPHost": "app.example.com", "clientRequestHTTPMethodName": "GET",
					"clientRequestPath": "/admin", "datetime": evTime,
					"rayName": "8A1B2C3D4E5F6789-IAD", "source": "firewallCustom",
				}},
			}}}},
		})
	}))
	defer cfSrv.Close()

	cfg := &config.Config{Cloudflare: config.CloudflareConfig{APIToken: "tok", BaseURL: cfSrv.URL, Timeout: 5 * time.Second}}
	client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	logSink := &controllableLogSink{name: "loki", err: errors.New("503")}
	prom := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	fanout := sinks.NewFanout([]sinks.LogSink{logSink}, []sinks.MetricSink{prom})
	r := New(cfg, client, store, fanout, prom, slog.New(slog.NewTextHandler(io.Discard, nil)))
	src := sources.NewFirewallEventsSource(client, store, []config.ZoneConfig{{ID: "z1", Name: "example.com"}}, config.FirewallEventsSourceConfig{
		Enabled: true, Interval: 2 * time.Minute, InitialLookback: time.Hour, Limit: 100,
	}, r.logger)
	ctx := context.Background()

	// Poll 1: logSink fails -> checkpoint must not advance, source unhealthy.
	r.pollOnce(ctx, src)
	if _, ok, _ := store.Get(ctx, "firewall:z1"); ok {
		t.Fatal("checkpoint firewall:z1 advanced despite logSink failure")
	}
	if isSourceHealthy(r, src.Name()) {
		t.Fatal("expected source unhealthy on logSink failure")
	}

	// Poll 2: logSink recovers -> previously failed event MUST be delivered (not dropped by s.seen).
	logSink.mu.Lock()
	logSink.err = nil
	logSink.mu.Unlock()
	r.pollOnce(ctx, src)

	if _, ok, _ := store.Get(ctx, "firewall:z1"); !ok {
		t.Fatal("checkpoint firewall:z1 did not advance after recovery")
	}
	logSink.mu.Lock()
	evCount2 := len(logSink.events)
	logSink.mu.Unlock()
	if evCount2 != 1 {
		t.Fatalf("expected 1 event delivered on recovery poll, got %d", evCount2)
	}
	if !isSourceHealthy(r, src.Name()) {
		t.Fatal("expected source healthy after recovery")
	}

	// Poll 3: committed -> 0 duplicate deliveries.
	r.pollOnce(ctx, src)
	logSink.mu.Lock()
	evCount3 := len(logSink.events)
	logSink.mu.Unlock()
	if evCount3 != 1 {
		t.Fatalf("expected no duplicate delivery on Poll 3, got %d total events", evCount3)
	}
}

func TestRunnerPollOnce_DefersCheckpointOnMetricSinkFailure(t *testing.T) {
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
				"httpRequestsAdaptiveGroups": []map[string]any{{
					"count": 25,
					"dimensions": map[string]any{
						"clientRequestHTTPHost": "app.example.com", "clientCountryName": "US",
						"edgeResponseStatus": 200, "originResponseStatus": 200, "securityAction": "",
					},
				}},
			}}}},
		})
	}))
	defer cfSrv.Close()

	cfg := &config.Config{Cloudflare: config.CloudflareConfig{APIToken: "tok", BaseURL: cfSrv.URL, Timeout: 5 * time.Second}}
	client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	mSink := &controllableMetricSink{name: "otlp", err: errors.New("429")}
	prom := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	fanout := sinks.NewFanout(nil, []sinks.MetricSink{mSink, prom})
	r := New(cfg, client, store, fanout, prom, slog.New(slog.NewTextHandler(io.Discard, nil)))
	src := sources.NewHTTPGroupsSource(client, store, []config.ZoneConfig{{ID: "z1", Name: "example.com"}}, config.HTTPGroupsSourceConfig{
		Enabled: true, Interval: 2 * time.Minute, Lag: 2 * time.Minute, Limit: 100,
	}, r.logger)
	ctx := context.Background()

	// Poll 1: metricSink fails -> checkpoint must not advance.
	r.pollOnce(ctx, src)
	if _, ok, _ := store.Get(ctx, "http_groups:z1"); ok {
		t.Fatal("checkpoint http_groups:z1 advanced despite metricSink failure")
	}

	// Poll 2 at identical time: metricSink recovers -> delivers metrics and commits.
	mSink.mu.Lock()
	mSink.err = nil
	mSink.mu.Unlock()
	r.pollOnce(ctx, src)

	if _, ok, _ := store.Get(ctx, "http_groups:z1"); !ok {
		t.Fatal("checkpoint http_groups:z1 did not advance after recovery")
	}
	mSink.mu.Lock()
	sampleCount2 := len(mSink.samples)
	mSink.mu.Unlock()
	if sampleCount2 != 1 {
		t.Fatalf("expected 1 metric sample on recovery, got %d", sampleCount2)
	}

	// Poll 3: committed -> 0 duplicate samples.
	r.pollOnce(ctx, src)
	mSink.mu.Lock()
	sampleCount3 := len(mSink.samples)
	mSink.mu.Unlock()
	if sampleCount3 != 1 {
		t.Fatalf("expected 0 duplicate metric samples on Poll 3, got %d total", sampleCount3)
	}
}

func TestRunnerPollOnce_DefersMixedSourceOnPartialSinkFailure(t *testing.T) {
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/graphql":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
					"firewallEventsAdaptive": []map[string]any{{
						"action": "block", "clientCountryName": "US", "clientIP": "203.0.113.10",
						"clientRequestHTTPHost": "app.example.com", "clientRequestHTTPMethodName": "GET",
						"clientRequestPath": "/admin", "datetime": "2026-04-01T12:00:00Z",
						"rayName": "8A1B2C3D4E5F6789-IAD", "source": "firewallCustom",
					}},
				}}}},
			})
		case "/accounts/acc-1/cfd_tunnel":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "tun-1", "name": "hurricane", "status": "healthy",
					"connections": []map[string]any{{"id": "c1", "colo_name": "IAD", "client_version": "2026.2.0"}},
				}},
			})
		}
	}))
	defer cfSrv.Close()

	cfg := &config.Config{Cloudflare: config.CloudflareConfig{APIToken: "tok", AccountID: "acc-1", BaseURL: cfSrv.URL, Timeout: 5 * time.Second}}
	client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	logSink := &controllableLogSink{name: "loki"}
	mSink := &controllableMetricSink{name: "otlp", err: errors.New("metric fail")}
	fanout := sinks.NewFanout([]sinks.LogSink{logSink}, []sinks.MetricSink{mSink})
	r := New(cfg, client, store, fanout, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()

	// Case A: FirewallEvents with WriteLogs ok and WriteMetrics failing -> neither checkpoint nor s.seen advances.
	fw := sources.NewFirewallEventsSource(client, store, []config.ZoneConfig{{ID: "z1", Name: "example.com"}}, config.FirewallEventsSourceConfig{
		Enabled: true, Interval: 2 * time.Minute, InitialLookback: time.Hour, Limit: 100,
	}, r.logger)
	r.pollOnce(ctx, fw)
	if _, ok, _ := store.Get(ctx, "firewall:z1"); ok {
		t.Fatal("firewall:z1 checkpoint advanced despite metric sink failure")
	}

	mSink.mu.Lock()
	mSink.err = nil
	mSink.mu.Unlock()
	r.pollOnce(ctx, fw)
	if _, ok, _ := store.Get(ctx, "firewall:z1"); !ok {
		t.Fatal("firewall:z1 checkpoint should advance after metric sink recovery")
	}

	// Case B: TunnelStatus with WriteLogs failing and metrics ok -> s.prev must not advance.
	logSink.mu.Lock()
	logSink.err = errors.New("log fail")
	logSink.events = nil
	logSink.mu.Unlock()
	tun := sources.NewTunnelStatusSource(client, "acc-1", config.IntervalSourceConfig{Enabled: true, Interval: time.Minute}, r.logger)
	r.pollOnce(ctx, tun)

	logSink.mu.Lock()
	logSink.err = nil
	logSink.mu.Unlock()
	r.pollOnce(ctx, tun)
	logSink.mu.Lock()
	tunEvents := len(logSink.events)
	logSink.mu.Unlock()
	if tunEvents != 1 {
		t.Fatalf("expected tunnel discovery event to replay after log sink recovery, got %d", tunEvents)
	}
}

func TestRunnerPollOnce_CommitErrorMarksSourceUnhealthy(t *testing.T) {
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
				"httpRequestsAdaptiveGroups": []map[string]any{{
					"count": 5,
					"dimensions": map[string]any{
						"clientRequestHTTPHost": "app.example.com", "clientCountryName": "US",
						"edgeResponseStatus": 200, "originResponseStatus": 200, "securityAction": "",
					},
				}},
			}}}},
		})
	}))
	defer cfSrv.Close()

	cfg := &config.Config{Cloudflare: config.CloudflareConfig{APIToken: "tok", BaseURL: cfSrv.URL, Timeout: 5 * time.Second}}
	client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
	store := newControllableCheckpointStore()
	store.failSet = true
	prom := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	fanout := sinks.NewFanout(nil, []sinks.MetricSink{prom})
	r := New(cfg, client, store, fanout, prom, slog.New(slog.NewTextHandler(io.Discard, nil)))
	src := sources.NewHTTPGroupsSource(client, store, []config.ZoneConfig{{ID: "z1", Name: "example.com"}}, config.HTTPGroupsSourceConfig{
		Enabled: true, Interval: 2 * time.Minute, Lag: 2 * time.Minute, Limit: 100,
	}, r.logger)

	r.pollOnce(context.Background(), src)
	if isSourceHealthy(r, src.Name()) {
		t.Fatal("expected source unhealthy when Commit returns store.Set error")
	}
	rendered := prom.Render()
	if !strings.Contains(rendered, `cloudflare_telemetry_poll_errors_total{source="http_groups"} 0`) {
		t.Fatalf("expected poll_errors_total=0 on Commit error (poll succeeded), got:\n%s", rendered)
	}
	if !strings.Contains(rendered, `cloudflare_telemetry_checkpoint_operations_total{op="set",status="error"} 1`) {
		t.Fatalf("expected checkpoint_operations_total{op=set,status=error}=1 on Commit error, got:\n%s", rendered)
	}
}

func parsePromHostCounts(rendered, metricName string) (map[string]float64, float64) {
	byHost := make(map[string]float64)
	var total float64
	prefix := metricName + "{"
	for _, line := range strings.Split(rendered, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		braceEnd := strings.LastIndexByte(line, '}')
		if braceEnd < 0 {
			continue
		}
		valStr := strings.TrimSpace(line[braceEnd+1:])
		val, err := strconv.ParseFloat(valStr, 64)
		if err != nil {
			continue
		}
		labelsPart := line[len(prefix):braceEnd]
		host := ""
		if idx := strings.Index(labelsPart, `http_host="`); idx >= 0 {
			rest := labelsPart[idx+len(`http_host="`):]
			if end := strings.IndexByte(rest, '"'); end >= 0 {
				host = rest[:end]
			}
		}
		byHost[host] += val
		total += val
	}
	return byHost, total
}

func TestRunner_LokiOutagePreservesFirewallHostCardinalityCap(t *testing.T) {
	var pollIdx atomic.Int32
	evTime := time.Now().UTC().Add(-30 * time.Second).Format(time.RFC3339)
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx := pollIdx.Add(1)
		mkRow := func(ray, host string) map[string]any {
			return map[string]any{
				"action":                      "block",
				"clientAsn":                   "13335",
				"clientCountryName":           "US",
				"clientIP":                    "203.0.113.10",
				"clientRequestHTTPHost":       host,
				"clientRequestHTTPMethodName": "GET",
				"clientRequestPath":           "/login",
				"datetime":                    evTime,
				"rayName":                     ray,
				"ruleId":                      "r1",
				"source":                      "firewallCustom",
				"userAgent":                   "bot",
			}
		}
		var rows []map[string]any
		if idx <= 10 {
			for h := 1; h <= 5; h++ {
				rows = append(rows, mkRow(
					fmt.Sprintf("outage-p%02d-h%d-IAD", idx, h),
					fmt.Sprintf("outage-p%02d-h%d.odysseylab.org", idx, h),
				))
			}
		} else {
			// On recovery poll (idx == 11) and post-recovery poll (idx == 12),
			// return 7 distinct hosts (2 high-frequency + 5 singletons).
			rows = []map[string]any{
				mkRow("rec-1-IAD", "app1.odysseylab.org"),
				mkRow("rec-2-IAD", "app1.odysseylab.org"),
				mkRow("rec-3-IAD", "app2.odysseylab.org"),
				mkRow("rec-4-IAD", "app2.odysseylab.org"),
				mkRow("rec-5-IAD", "edge1.odysseylab.org"),
				mkRow("rec-6-IAD", "edge2.odysseylab.org"),
				mkRow("rec-7-IAD", "edge3.odysseylab.org"),
				mkRow("rec-8-IAD", "edge4.odysseylab.org"),
				mkRow("rec-9-IAD", "edge5.odysseylab.org"),
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
				"firewallEventsAdaptive": rows,
			}}}},
		})
	}))
	defer cfSrv.Close()

	cfg := &config.Config{Cloudflare: config.CloudflareConfig{APIToken: "tok", BaseURL: cfSrv.URL, Timeout: 5 * time.Second}}
	client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	logSink := &controllableLogSink{name: "loki", err: errors.New("loki 503 service unavailable")}
	prom := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	fanout := sinks.NewFanout([]sinks.LogSink{logSink}, []sinks.MetricSink{prom})
	r := New(cfg, client, store, fanout, prom, slog.New(slog.NewTextHandler(io.Discard, nil)))
	src := sources.NewFirewallEventsSource(client, store, []config.ZoneConfig{{ID: "z1", Name: "odysseylab.org"}}, config.FirewallEventsSourceConfig{
		Enabled: true, Interval: 2 * time.Minute, InitialLookback: time.Hour, Limit: 100, MaxHosts: 5,
	}, r.logger)
	ctx := context.Background()

	// 10 polls during Loki outage with 5 fresh hosts per poll (50 distinct hosts total).
	for i := 1; i <= 10; i++ {
		r.pollOnce(ctx, src)
		if _, ok, _ := store.Get(ctx, "firewall:z1"); ok {
			t.Fatalf("Poll %d: checkpoint advanced despite Loki failure", i)
		}
		byHost, total := parsePromHostCounts(prom.Render(), "cloudflare_zone_waf_events_total")
		if len(byHost) != 0 || total != 0 {
			t.Fatalf("Poll %d: expected 0 WAF counter series during Loki outage, got %v (total=%v)", i, byHost, total)
		}
	}

	// Poll 11: Loki recovers -> emits 9 events, admits <= 5 hosts (+ _other_ <= 6), no double-counting.
	logSink.mu.Lock()
	logSink.err = nil
	logSink.mu.Unlock()
	r.pollOnce(ctx, src)

	if _, ok, _ := store.Get(ctx, "firewall:z1"); !ok {
		t.Fatal("expected checkpoint firewall:z1 to advance after Loki recovery")
	}
	byHost, total := parsePromHostCounts(prom.Render(), "cloudflare_zone_waf_events_total")
	if len(byHost) > 6 {
		t.Fatalf("cardinality leak after recovery: got %d distinct http_host series (%v), want <= 6", len(byHost), byHost)
	}
	if total != 9 {
		t.Fatalf("expected exact WAF counter total=9 on recovery (no double-count), got %v (%v)", total, byHost)
	}
	if byHost["app1.odysseylab.org"] != 2 || byHost["app2.odysseylab.org"] != 2 || byHost["_other_"] != 2 {
		t.Fatalf("unexpected WAF host counts on recovery: %v", byHost)
	}

	logSink.mu.Lock()
	delivered := append([]model.LogEvent(nil), logSink.events...)
	logSink.mu.Unlock()
	if len(delivered) != 9 {
		t.Fatalf("expected 9 delivered log events on recovery, got %d", len(delivered))
	}
	for _, ev := range delivered {
		if ev.Attributes["http.host"] == "_other_" {
			t.Fatalf("log event must preserve exact http.host, got _other_: %+v", ev)
		}
	}

	// Poll 12: duplicate payload after commit -> zero new logs or counter increments.
	r.pollOnce(ctx, src)
	_, totalAfter := parsePromHostCounts(prom.Render(), "cloudflare_zone_waf_events_total")
	if totalAfter != 9 {
		t.Fatalf("expected WAF counter total to stay 9 after commit, got %v", totalAfter)
	}
}

func TestRunner_PartialMetricSinkFailurePreservesHostCardinalityCap(t *testing.T) {
	t.Run("http_groups", func(t *testing.T) {
		var pollIdx atomic.Int32
		cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			idx := pollIdx.Add(1)
			rows := make([]map[string]any, 0, 4)
			for h := 1; h <= 4; h++ {
				rows = append(rows, map[string]any{
					"count": 10 - h,
					"dimensions": map[string]any{
						"clientRequestHTTPHost": fmt.Sprintf("hg-p%d-h%d.odysseylab.org", idx, h),
						"clientCountryName":     "US",
						"edgeResponseStatus":    200,
						"originResponseStatus":  200,
						"securityAction":        "",
					},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
					"httpRequestsAdaptiveGroups": rows,
				}}}},
			})
		}))
		defer cfSrv.Close()

		cfg := &config.Config{Cloudflare: config.CloudflareConfig{APIToken: "tok", BaseURL: cfSrv.URL, Timeout: 5 * time.Second}}
		client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
		store := checkpoint.NewMemoryStore()
		badMetricSink := &controllableMetricSink{name: "otlp", err: errors.New("otlp 503")}
		prom := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
		fanout := sinks.NewFanout(nil, []sinks.MetricSink{prom, badMetricSink})
		r := New(cfg, client, store, fanout, prom, slog.New(slog.NewTextHandler(io.Discard, nil)))
		src := sources.NewHTTPGroupsSource(client, store, []config.ZoneConfig{{ID: "z1", Name: "odysseylab.org"}}, config.HTTPGroupsSourceConfig{
			Enabled: true, Interval: 2 * time.Minute, Lag: 2 * time.Minute, Limit: 100, MaxHosts: 3,
		}, r.logger)
		ctx := context.Background()

		// 5 polls where required OTLP fails: Prometheus counters MUST NOT increment (no double-counting!).
		for i := 1; i <= 5; i++ {
			r.pollOnce(ctx, src)
			if _, ok, _ := store.Get(ctx, "http_groups:z1"); ok {
				t.Fatalf("Poll %d: checkpoint advanced despite OTLP failure", i)
			}
			byHost, total := parsePromHostCounts(prom.Render(), "cloudflare_zone_requests_total")
			if len(byHost) != 0 || total != 0 {
				t.Fatalf("Poll %d: expected 0 Prometheus counter series while required OTLP failed, got %v (total=%v)", i, byHost, total)
			}
		}

		// Recovery poll: OTLP succeeds -> checkpoint advances, series count <= 4 (MaxHosts=3 + _other_).
		badMetricSink.mu.Lock()
		badMetricSink.err = nil
		badMetricSink.mu.Unlock()
		r.pollOnce(ctx, src)
		if _, ok, _ := store.Get(ctx, "http_groups:z1"); !ok {
			t.Fatal("expected checkpoint http_groups:z1 to advance on recovery")
		}
		byHost, total := parsePromHostCounts(prom.Render(), "cloudflare_zone_requests_total")
		if len(byHost) > 4 || total != 30 {
			t.Fatalf("post-recovery unexpected counts: series=%d total=%v (%v)", len(byHost), total, byHost)
		}
	})

	t.Run("firewall_events", func(t *testing.T) {
		var pollIdx atomic.Int32
		cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			idx := pollIdx.Add(1)
			rows := make([]map[string]any, 0, 4)
			for h := 1; h <= 4; h++ {
				rows = append(rows, map[string]any{
					"action":                      "block",
					"clientCountryName":           "US",
					"clientIP":                    "203.0.113.10",
					"clientRequestHTTPHost":       fmt.Sprintf("fw-p%d-h%d.odysseylab.org", idx, h),
					"clientRequestHTTPMethodName": "GET",
					"clientRequestPath":           "/admin",
					"datetime":                    "2026-04-01T12:00:00Z",
					"rayName":                     fmt.Sprintf("ray-p%d-h%d-IAD", idx, h),
					"source":                      "firewallCustom",
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
					"firewallEventsAdaptive": rows,
				}}}},
			})
		}))
		defer cfSrv.Close()

		cfg := &config.Config{Cloudflare: config.CloudflareConfig{APIToken: "tok", BaseURL: cfSrv.URL, Timeout: 5 * time.Second}}
		client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
		store := checkpoint.NewMemoryStore()
		logSink := &controllableLogSink{name: "loki"}
		badMetricSink := &controllableMetricSink{name: "otlp", err: errors.New("otlp 503")}
		prom := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
		fanout := sinks.NewFanout([]sinks.LogSink{logSink}, []sinks.MetricSink{prom, badMetricSink})
		r := New(cfg, client, store, fanout, prom, slog.New(slog.NewTextHandler(io.Discard, nil)))
		src := sources.NewFirewallEventsSource(client, store, []config.ZoneConfig{{ID: "z1", Name: "odysseylab.org"}}, config.FirewallEventsSourceConfig{
			Enabled: true, Interval: 2 * time.Minute, InitialLookback: time.Hour, Limit: 100, MaxHosts: 3,
		}, r.logger)
		ctx := context.Background()

		for i := 1; i <= 4; i++ {
			r.pollOnce(ctx, src)
			if _, ok, _ := store.Get(ctx, "firewall:z1"); ok {
				t.Fatalf("Poll %d: checkpoint advanced despite OTLP failure", i)
			}
			byHost, total := parsePromHostCounts(prom.Render(), "cloudflare_zone_waf_events_total")
			if len(byHost) != 0 || total != 0 {
				t.Fatalf("Poll %d: expected 0 WAF counter series while required OTLP failed, got %v", i, byHost)
			}
		}

		badMetricSink.mu.Lock()
		badMetricSink.err = nil
		badMetricSink.mu.Unlock()
		r.pollOnce(ctx, src)
		if _, ok, _ := store.Get(ctx, "firewall:z1"); !ok {
			t.Fatal("expected checkpoint firewall:z1 to advance on recovery")
		}
		byHost, total := parsePromHostCounts(prom.Render(), "cloudflare_zone_waf_events_total")
		if len(byHost) > 4 || total != 4 {
			t.Fatalf("post-recovery WAF unexpected counts: series=%d total=%v (%v)", len(byHost), total, byHost)
		}
	})
}

func TestRunner_TunnelStatusUpdatesGaugesOnLogSinkFailure(t *testing.T) {
	var phase atomic.Int32
	phase.Store(1)
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if phase.Load() == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id":     "tun-1",
					"name":   "hurricane",
					"status": "healthy",
					"connections": []map[string]any{
						{"id": "c1", "colo_name": "IAD", "client_version": "2026.2.0"},
						{"id": "c2", "colo_name": "EWR", "client_version": "2026.2.0"},
					},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result": []map[string]any{{
				"id":          "tun-1",
				"name":        "hurricane",
				"status":      "degraded",
				"connections": []map[string]any{},
			}},
		})
	}))
	defer cfSrv.Close()

	cfg := &config.Config{Cloudflare: config.CloudflareConfig{APIToken: "tok", AccountID: "acc-1", BaseURL: cfSrv.URL, Timeout: 5 * time.Second}}
	client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	logSink := &controllableLogSink{name: "loki"}
	prom := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	fanout := sinks.NewFanout([]sinks.LogSink{logSink}, []sinks.MetricSink{prom})
	r := New(cfg, client, store, fanout, prom, slog.New(slog.NewTextHandler(io.Discard, nil)))
	src := sources.NewTunnelStatusSource(client, "acc-1", config.IntervalSourceConfig{Enabled: true, Interval: time.Minute}, r.logger)
	ctx := context.Background()

	// Poll 1: healthy with 2 connections -> commits prev=healthy(2).
	r.pollOnce(ctx, src)
	if out := prom.Render(); !strings.Contains(out, `cloudflare_tunnel_up{account="acc-1",tunnel_name="hurricane"} 1`) ||
		!strings.Contains(out, `colo="IAD"`) || !strings.Contains(out, `colo="EWR"`) {
		t.Fatalf("Poll 1 unexpected gauges:\n%s", out)
	}

	// Poll 2: healthy -> degraded (0 connections) while LogSink fails.
	// Gauges MUST update immediately (up=0, connections cleared), while s.prev rolls back.
	phase.Store(2)
	logSink.mu.Lock()
	logSink.err = errors.New("loki 503")
	logSink.events = nil
	logSink.mu.Unlock()

	r.pollOnce(ctx, src)
	if isSourceHealthy(r, src.Name()) {
		t.Fatal("expected source unhealthy when WriteLogs fails")
	}
	out2 := prom.Render()
	if !strings.Contains(out2, `cloudflare_tunnel_up{account="acc-1",tunnel_name="hurricane"} 0`) {
		t.Fatalf("expected cloudflare_tunnel_up=0 immediately on degraded poll even when WriteLogs fails:\n%s", out2)
	}
	if strings.Contains(out2, "cloudflare_tunnel_connections") {
		t.Fatalf("expected cloudflare_tunnel_connections cleared immediately even when WriteLogs fails:\n%s", out2)
	}

	// Poll 3: still degraded, LogSink recovers -> state-change alert replays.
	logSink.mu.Lock()
	logSink.err = nil
	logSink.mu.Unlock()
	r.pollOnce(ctx, src)

	logSink.mu.Lock()
	evCount := len(logSink.events)
	var firstEv model.LogEvent
	if evCount > 0 {
		firstEv = logSink.events[0]
	}
	logSink.mu.Unlock()
	if evCount != 1 || firstEv.Severity != "warn" || !strings.Contains(firstEv.Message, "healthy->degraded") {
		t.Fatalf("expected replayed healthy->degraded warn event on recovery, got count=%d ev=%+v", evCount, firstEv)
	}
	if !isSourceHealthy(r, src.Name()) {
		t.Fatal("expected source healthy after recovery")
	}

	// Poll 4: unchanged degraded -> no duplicate alert.
	r.pollOnce(ctx, src)
	logSink.mu.Lock()
	evCount4 := len(logSink.events)
	logSink.mu.Unlock()
	if evCount4 != 1 {
		t.Fatalf("expected no duplicate alert on Poll 4, got %d total events", evCount4)
	}
}

func TestRunner_TypedNilMetricsGuardAndStartupDiscovery(t *testing.T) {
	t.Run("typed-nil PrometheusSink does not panic", func(t *testing.T) {
		var nilProm *sinks.PrometheusSink
		cfg := &config.Config{
			Cloudflare: config.CloudflareConfig{APIToken: "tok", AccountID: "acc-1"},
		}
		r := New(cfg, nil, checkpoint.NewMemoryStore(), sinks.NewFanout(nil, nil), nilProm, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if r.metrics != nil {
			t.Fatalf("expected r.metrics == nil for typed-nil *PrometheusSink")
		}
		r.recordCheckpointOp("set", nil)
		r.recordLossEvent("firewall_events", "truncated", 1)
	})

	t.Run("account-only config skips DiscoverZones", func(t *testing.T) {
		var zoneHits atomic.Int32
		cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/zones" {
				zoneHits.Add(1)
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		}))
		defer cfSrv.Close()

		cfg := &config.Config{
			Cloudflare: config.CloudflareConfig{APIToken: "tok", AccountID: "acc-1", BaseURL: cfSrv.URL, Timeout: 5 * time.Second},
			Sources: config.SourcesConfig{
				TunnelStatus: config.IntervalSourceConfig{Enabled: true, Interval: time.Hour},
			},
		}
		client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
		r := New(cfg, client, checkpoint.NewMemoryStore(), sinks.NewFanout(nil, nil), nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		r.jitterFn = func(string, time.Duration) time.Duration { return 0 }
		r.discoveryBaseDelay = 0

		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		if err := r.Run(ctx); err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if zoneHits.Load() != 0 {
			t.Fatalf("expected 0 /zones calls for account-only config, got %d", zoneHits.Load())
		}
	})

	t.Run("zone discovery failure sets PhaseDiscoveryFailed and fails fast", func(t *testing.T) {
		var attempts atomic.Int32
		cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden"))
		}))
		defer cfSrv.Close()

		cfg := &config.Config{
			Cloudflare: config.CloudflareConfig{APIToken: "tok", BaseURL: cfSrv.URL, Timeout: 2 * time.Second},
			Sources: config.SourcesConfig{
				FirewallEvents: config.FirewallEventsSourceConfig{Enabled: true, Interval: 2 * time.Minute, Limit: 100},
			},
		}
		tracker := health.NewTracker()
		r := New(cfg, cloudflare.NewClient(cfSrv.URL, "tok", 2*time.Second), checkpoint.NewMemoryStore(), nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		r.SetHealthReporter(tracker)
		r.discoveryBaseDelay = 0

		err := r.Run(context.Background())
		if err == nil {
			t.Fatal("expected Run error when zone discovery fails")
		}
		if attempts.Load() != defaultDiscoveryAttempts {
			t.Errorf("discovery attempts = %d, want %d", attempts.Load(), defaultDiscoveryAttempts)
		}
		if snap := tracker.Snapshot(time.Now()); snap.Phase != health.PhaseDiscoveryFailed {
			t.Errorf("tracker phase = %q, want %q", snap.Phase, health.PhaseDiscoveryFailed)
		}
	})

	t.Run("nextPollWait and classifyPollError", func(t *testing.T) {
		if got := nextPollWait(time.Minute, 1, &httpclient.RateLimitError{StatusCode: 429, RetryAfter: 90 * time.Second}); got != 90*time.Second {
			t.Errorf("rate limit wait = %v, want 90s", got)
		}
		if got := nextPollWait(time.Minute, 5, &cloudflare.APIError{StatusCode: 403}); got != maxAuthBackoff {
			t.Errorf("auth max backoff = %v, want %v", got, maxAuthBackoff)
		}
		if got := nextPollWait(time.Minute, 5, errors.New("503")); got != 4*time.Minute {
			t.Errorf("transient max backoff = %v, want 4m", got)
		}
		if got := classifyPollError(&httpclient.RateLimitError{StatusCode: 429}, nil, nil); got != health.ErrorRateLimited {
			t.Errorf("classify rate limit = %q", got)
		}
		if got := classifyPollError(&cloudflare.APIError{StatusCode: 401}, nil, nil); got != health.ErrorAuth {
			t.Errorf("classify auth = %q", got)
		}
		if got := classifyPollError(nil, errors.New("sink"), nil); got != health.ErrorSink {
			t.Errorf("classify sink = %q", got)
		}
		if got := classifyPollError(nil, nil, errors.New("ckpt")); got != health.ErrorCheckpoint {
			t.Errorf("classify checkpoint = %q", got)
		}
	})
}

func TestRunnerRun_NilMetricsWithHealthServerTransitions(t *testing.T) {
	queryHealthEndpoint := func(t *testing.T, client *http.Client, baseURL, path string) (int, health.HealthEnvelope) {
		t.Helper()
		resp, err := client.Get(baseURL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		var env health.HealthEnvelope
		if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
			t.Fatalf("decode %s JSON: %v", path, err)
		}
		return resp.StatusCode, env
	}

	startHealthServer := func(t *testing.T, tracker *health.Tracker) (string, func()) {
		t.Helper()
		srv := health.NewServer("127.0.0.1:0", tracker)
		hCtx, hCancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- srv.Start(hCtx)
		}()

		var addr string
		for range 100 {
			addr = srv.Addr()
			if addr != "" && addr != "127.0.0.1:0" {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if addr == "" || addr == "127.0.0.1:0" {
			hCancel()
			t.Fatal("health.Server did not bind ephemeral port")
		}
		stop := func() {
			hCancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("health.Server.Start returned error: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Error("timed out waiting for health.Server shutdown")
			}
		}
		return "http://" + addr, stop
	}

	t.Run("untyped nil MetricsRecorder transitions starting to running and ready", func(t *testing.T) {
		var (
			pollEnteredOnce sync.Once
			pollEntered     = make(chan struct{})
			allowPoll       = make(chan struct{})
			lokiHits        atomic.Int32
		)

		cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/zones":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result": []map[string]any{{
						"id":   "z-nil-1",
						"name": "example.com",
						"plan": map[string]any{"name": "Free Website"},
					}},
				})
			case r.Method == http.MethodPost && r.URL.Path == "/graphql":
				var req struct {
					Query string `json:"query"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				switch {
				case strings.Contains(req.Query, "settings"):
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
							"settings": map[string]any{
								"firewallEventsAdaptive":     map[string]any{"enabled": true},
								"httpRequestsAdaptiveGroups": map[string]any{"enabled": false},
								"httpRequests1mGroups":       map[string]any{"enabled": false},
								"dnsAnalyticsAdaptiveGroups": map[string]any{"enabled": false},
							},
						}}}},
					})
				case strings.Contains(req.Query, "firewallEventsAdaptive"):
					pollEnteredOnce.Do(func() { close(pollEntered) })
					<-allowPoll
					_ = json.NewEncoder(w).Encode(map[string]any{
						"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
							"firewallEventsAdaptive": []map[string]any{{
								"action":                      "block",
								"clientCountryName":           "US",
								"clientIP":                    "203.0.113.10",
								"clientRequestHTTPHost":       "app.example.com",
								"clientRequestHTTPMethodName": "GET",
								"clientRequestPath":           "/login",
								"datetime":                    time.Now().UTC().Add(-30 * time.Second).Format(time.RFC3339),
								"rayName":                     "1122334455667788-IAD",
								"source":                      "firewallCustom",
							}},
						}}}},
					})
				default:
					http.Error(w, "unexpected graphql query", http.StatusBadRequest)
				}
			default:
				http.Error(w, "not found", http.StatusNotFound)
			}
		}))
		defer cfSrv.Close()

		lokiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			lokiHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
		defer lokiSrv.Close()

		tracker := health.NewTracker()
		healthURL, stopHealth := startHealthServer(t, tracker)
		defer stopHealth()
		probeClient := httpclient.NewLoopbackClient(2 * time.Second)

		// Before Runner.Run starts: /healthz -> 200 starting, /readyz -> 503 starting.
		hCode, hEnv := queryHealthEndpoint(t, probeClient, healthURL, "/healthz")
		rCode, rEnv := queryHealthEndpoint(t, probeClient, healthURL, "/readyz")
		if hCode != http.StatusOK || hEnv.Phase != health.PhaseStarting || hEnv.Status != "starting" {
			t.Fatalf("initial /healthz = (%d, %+v), want (200, starting)", hCode, hEnv)
		}
		if rCode != http.StatusServiceUnavailable || rEnv.Phase != health.PhaseStarting || rEnv.Status != "starting" {
			t.Fatalf("initial /readyz = (%d, %+v), want (503, starting)", rCode, rEnv)
		}

		cfg := &config.Config{
			Cloudflare: config.CloudflareConfig{
				APIToken: "tok",
				BaseURL:  cfSrv.URL,
				Timeout:  5 * time.Second,
			},
			Sources: config.SourcesConfig{
				FirewallEvents: config.FirewallEventsSourceConfig{
					Enabled:         true,
					Interval:        time.Hour,
					InitialLookback: time.Hour,
					Limit:           100,
				},
			},
			Logging: config.LoggingConfig{
				Level:             "info",
				Format:            "json",
				HeartbeatInterval: 25 * time.Millisecond,
			},
		}

		lokiSink := sinks.NewLokiSink(config.LokiSinkConfig{Enabled: true, Endpoint: lokiSrv.URL}, lokiSrv.Client())
		fanout := sinks.NewFanout([]sinks.LogSink{lokiSink}, nil)
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))

		// PrometheusSink disabled: pass untyped nil MetricsRecorder.
		r := New(cfg, cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second), checkpoint.NewMemoryStore(), fanout, nil, logger)
		r.SetHealthReporter(tracker)
		r.jitterFn = func(string, time.Duration) time.Duration { return 0 }
		r.discoveryBaseDelay = 0

		runCtx, runCancel := context.WithCancel(context.Background())
		defer runCancel()
		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- r.Run(runCtx)
		}()

		// Wait until discovery/registration finishes and first poll begins (PhaseRunning, awaiting_first_poll).
		select {
		case <-pollEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for first poll to start")
		}

		hCode, hEnv = queryHealthEndpoint(t, probeClient, healthURL, "/healthz")
		rCode, rEnv = queryHealthEndpoint(t, probeClient, healthURL, "/readyz")
		if hCode != http.StatusOK || hEnv.Phase != health.PhaseRunning || hEnv.Status != "ok" {
			t.Fatalf("pre-first-poll /healthz = (%d, %+v), want (200, running/ok)", hCode, hEnv)
		}
		if rCode != http.StatusServiceUnavailable || rEnv.Phase != health.PhaseRunning || rEnv.Reason != "awaiting_first_poll" {
			t.Fatalf("pre-first-poll /readyz = (%d, %+v), want (503, awaiting_first_poll)", rCode, rEnv)
		}

		// Unblock poll and wait for /readyz to transition to 200 OK.
		close(allowPoll)
		deadline := time.Now().Add(5 * time.Second)
		for {
			rCode, rEnv = queryHealthEndpoint(t, probeClient, healthURL, "/readyz")
			if rCode == http.StatusOK && rEnv.Status == "ok" && lokiHits.Load() >= 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for /readyz 200 OK; last=(%d, %+v) lokiHits=%d", rCode, rEnv, lokiHits.Load())
			}
			time.Sleep(15 * time.Millisecond)
		}

		hCode, hEnv = queryHealthEndpoint(t, probeClient, healthURL, "/healthz")
		if hCode != http.StatusOK || hEnv.Status != "ok" || hEnv.Sources["firewall_events"].Status != "ok" {
			t.Fatalf("post-poll /healthz = (%d, %+v), want (200, ok)", hCode, hEnv)
		}
		if rEnv.Sources["firewall_events"].Successes < 1 {
			t.Fatalf("expected firewall_events successes >= 1, got %+v", rEnv.Sources["firewall_events"])
		}

		runCancel()
		select {
		case err := <-runErrCh:
			if err != nil {
				t.Fatalf("Runner.Run returned error on shutdown: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for Runner.Run shutdown")
		}
	})

	t.Run("typed-nil PrometheusSink transitions degraded and recovers cleanly", func(t *testing.T) {
		var allowRecover atomic.Bool
		cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/accounts/acc-1/cfd_tunnel" {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			if !allowRecover.Load() {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1000,"message":"temporary bad request"}]}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id":          "tun-1",
					"name":        "hurricane",
					"status":      "healthy",
					"connections": []map[string]any{{"id": "c1", "colo_name": "IAD", "client_version": "2026.2.0"}},
				}},
			})
		}))
		defer cfSrv.Close()

		tracker := health.NewTracker()
		healthURL, stopHealth := startHealthServer(t, tracker)
		defer stopHealth()
		probeClient := httpclient.NewLoopbackClient(2 * time.Second)

		cfg := &config.Config{
			Cloudflare: config.CloudflareConfig{
				APIToken:  "tok",
				AccountID: "acc-1",
				BaseURL:   cfSrv.URL,
				Timeout:   2 * time.Second,
			},
			Sources: config.SourcesConfig{
				TunnelStatus: config.IntervalSourceConfig{
					Enabled:  true,
					Interval: 25 * time.Millisecond,
				},
			},
		}

		var nilProm *sinks.PrometheusSink
		fanout := sinks.NewFanout([]sinks.LogSink{&mockLogSink{name: "noop-log"}}, nil)
		r := New(cfg, cloudflare.NewClient(cfSrv.URL, "tok", 2*time.Second), checkpoint.NewMemoryStore(), fanout, nilProm, slog.New(slog.NewTextHandler(io.Discard, nil)))
		r.SetHealthReporter(tracker)
		r.jitterFn = func(string, time.Duration) time.Duration { return 0 }

		runCtx, runCancel := context.WithCancel(context.Background())
		defer runCancel()
		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- r.Run(runCtx)
		}()

		// Wait for poll failure: /healthz stays 200 ("degraded"), /readyz transitions to 503 ("unhealthy").
		deadline := time.Now().Add(5 * time.Second)
		for {
			hCode, hEnv := queryHealthEndpoint(t, probeClient, healthURL, "/healthz")
			rCode, rEnv := queryHealthEndpoint(t, probeClient, healthURL, "/readyz")
			if hCode == http.StatusOK && hEnv.Status == "degraded" &&
				rCode == http.StatusServiceUnavailable && rEnv.Status == "unhealthy" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for degraded /healthz and 503 /readyz; healthz=(%d,%+v) readyz=(%d,%+v)", hCode, hEnv, rCode, rEnv)
			}
			time.Sleep(15 * time.Millisecond)
		}

		// Allow Cloudflare endpoint to succeed and verify /healthz + /readyz both recover to 200 OK.
		allowRecover.Store(true)
		deadline = time.Now().Add(5 * time.Second)
		for {
			hCode, hEnv := queryHealthEndpoint(t, probeClient, healthURL, "/healthz")
			rCode, rEnv := queryHealthEndpoint(t, probeClient, healthURL, "/readyz")
			if hCode == http.StatusOK && hEnv.Status == "ok" &&
				rCode == http.StatusOK && rEnv.Status == "ok" &&
				rEnv.Sources["tunnel_status"].Status == "ok" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for recovery; healthz=(%d,%+v) readyz=(%d,%+v)", hCode, hEnv, rCode, rEnv)
			}
			time.Sleep(15 * time.Millisecond)
		}

		runCancel()
		select {
		case err := <-runErrCh:
			if err != nil {
				t.Fatalf("Runner.Run returned error on shutdown: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for Runner.Run shutdown")
		}
	})
}
