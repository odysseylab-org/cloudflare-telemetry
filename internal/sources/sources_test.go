package sources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

func pollAndCommit(t *testing.T, ctx context.Context, src Source) ([]model.LogEvent, []model.MetricSample, error) {
	t.Helper()
	events, metrics, err := src.Poll(ctx)
	if c, ok := src.(Committer); ok {
		if cerr := c.Commit(ctx); cerr != nil {
			t.Fatalf("Commit: %v", cerr)
		}
	}
	return events, metrics, err
}

func TestRayIDNormalization(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"8a1B2c3D4e5F6789-IAD", "8a1b2c3d4e5f6789"},
		{"  ABCDEF0123456789-EWR  ", "abcdef0123456789"},
		{"9988776655443322", "9988776655443322"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := model.NormalizeRayID(tc.raw); got != tc.want {
			t.Errorf("NormalizeRayID(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestFirewallEventsSource(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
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
									"clientIP":                    "203.0.113.10",
									"clientRequestHTTPHost":       "app.example.com",
									"clientRequestHTTPMethodName": "GET",
									"clientRequestPath":           "/admin",
									"datetime":                    "2026-04-01T12:00:00Z",
									"rayName":                     "8A1B2C3D4E5F6789-IAD",
									"ruleId":                      "rule-123",
									"source":                      "firewallCustom",
									"userAgent":                   "curl/8.0",
								},
								{
									"action":                      "block",
									"clientAsn":                   "13335",
									"clientCountryName":           "US",
									"clientIP":                    "203.0.113.11",
									"clientRequestHTTPHost":       "app.example.com",
									"clientRequestHTTPMethodName": "POST",
									"clientRequestPath":           "/login",
									"datetime":                    "2026-04-01T12:00:05Z",
									"rayName":                     "8a1b2c3d4e5f6790-EWR",
									"ruleId":                      "rule-123",
									"source":                      "firewallCustom",
									"userAgent":                   "bot/1.0",
								},
							},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	client := cloudflare.NewClient(srv.URL, "test-token", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	src := NewFirewallEventsSource(
		client,
		store,
		[]config.ZoneConfig{{ID: "z1", Name: "example.com"}},
		config.EventSourceConfig{Enabled: true, Interval: 2 * time.Minute, InitialLookback: time.Hour, Limit: 100},
		nil,
	)
	fixedNow := time.Date(2026, 4, 1, 12, 1, 0, 0, time.UTC)
	src.now = func() time.Time { return fixedNow }

	events, metrics, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(events))
	}
	ev := events[0]
	if ev.Dataset != "firewall" || ev.RayID != "8a1b2c3d4e5f6789" || ev.Zone != "example.com" {
		t.Fatalf("unexpected event header: %+v", ev)
	}
	wantAttrs := map[string]any{
		"client.ip":        "203.0.113.10",
		"client.country":   "US",
		"client.asn":       "13335",
		"http.host":        "app.example.com",
		"http.method":      "GET",
		"http.path":        "/admin",
		"http.user_agent":  "curl/8.0",
		"security.action":  "block",
		"security.source":  "firewallCustom",
		"security.rule_id": "rule-123",
	}
	for k, want := range wantAttrs {
		if ev.Attributes[k] != want {
			t.Errorf("attr %q = %v, want %v", k, ev.Attributes[k], want)
		}
	}
	if len(metrics) != 1 || metrics[0].Name != "cloudflare_zone_waf_events_total" || metrics[0].Value != 2 {
		t.Fatalf("unexpected metrics: %+v", metrics)
	}
	if metrics[0].Labels["http_host"] != "app.example.com" {
		t.Errorf("waf metric label http_host = %q, want %q", metrics[0].Labels["http_host"], "app.example.com")
	}
	if metrics[0].Labels["host"] != "" {
		t.Errorf("waf metric label host = %q, want empty", metrics[0].Labels["host"])
	}

	// Second poll with identical API payload must deduplicate both events.
	events2, metrics2, err := src.Poll(ctx)
	if err != nil {
		t.Fatalf("second Poll: %v", err)
	}
	if len(events2) != 0 || len(metrics2) != 0 {
		t.Fatalf("expected 0 events/metrics on duplicate poll, got %d / %d", len(events2), len(metrics2))
	}
}

func TestHTTPGroupsSource(t *testing.T) {
	ctx := context.Background()
	var seenQueries []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		seenQueries = append(seenQueries, req.Query)

		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"viewer": map[string]any{
					"zones": []map[string]any{
						{
							"httpRequestsAdaptiveGroups": []map[string]any{
								{
									"count": 42,
									"dimensions": map[string]any{
										"clientRequestHTTPHost": "app.example.com",
										"clientCountryName":     "US",
										"edgeResponseStatus":    200,
										"originResponseStatus":  200,
										"securityAction":        "",
									},
								},
								{
									"count": 7,
									"dimensions": map[string]any{
										"clientRequestHTTPHost": "app.example.com",
										"clientCountryName":     "RU",
										"edgeResponseStatus":    403,
										"originResponseStatus":  0,
										"securityAction":        "block",
									},
								},
							},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	client := cloudflare.NewClient(srv.URL, "test-token", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	src := NewHTTPGroupsSource(
		client,
		store,
		[]config.ZoneConfig{{ID: "z1", Name: "example.com"}},
		config.HTTPGroupsSourceConfig{
			Enabled:    true,
			Interval:   2 * time.Minute,
			Lag:        2 * time.Minute,
			Limit:      1000,
			Dimensions: config.DefaultHTTPDimensions,
		},
		nil,
	)

	now := time.Date(2026, 4, 1, 12, 10, 0, 0, time.UTC)
	src.now = func() time.Time { return now }

	_, metrics, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(metrics) != 2 {
		t.Fatalf("expected 2 metric samples, got %d", len(metrics))
	}
	if len(seenQueries) != 1 || !strings.Contains(seenQueries[0], "originResponseStatus") {
		t.Fatalf("expected configured dimensions in GraphQL query")
	}

	var sawOrigin, sawEdge bool
	for _, m := range metrics {
		if m.Name != "cloudflare_zone_requests_total" || m.Type != model.MetricCounter {
			t.Fatalf("unexpected metric: %+v", m)
		}
		if m.Labels["http_host"] != "app.example.com" {
			t.Errorf("http metric label http_host = %q, want %q", m.Labels["http_host"], "app.example.com")
		}
		if m.Labels["host"] != "" {
			t.Errorf("http metric label host = %q, want empty", m.Labels["host"])
		}
		if m.Labels["edge_status"] == "200" && m.Labels["reached_origin"] == "true" && m.Value == 42 {
			sawOrigin = true
		}
		if m.Labels["edge_status"] == "403" && m.Labels["reached_origin"] == "false" && m.Labels["security_action"] == "block" && m.Value == 7 {
			sawEdge = true
		}
	}
	if !sawOrigin || !sawEdge {
		t.Fatalf("missing expected origin/edge samples: %+v", metrics)
	}

	// Polling again at the same timestamp must be a no-op (non-overlapping settled window).
	_, metrics2, err := src.Poll(ctx)
	if err != nil {
		t.Fatalf("second Poll: %v", err)
	}
	if len(metrics2) != 0 {
		t.Fatalf("expected 0 metrics when window has not advanced, got %d", len(metrics2))
	}
}

func TestAccessRequestsSource(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/accounts/acc-1/access/logs/access_requests" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result": []map[string]any{
				{
					"action":     "login",
					"allowed":    false,
					"app_uid":    "app-xyz",
					"created_at": "2026-04-01T12:00:00Z",
					"ip_address": "198.51.100.5",
					"country":    "DE",
					"ray_id":     "AABBCCDDEEFF0011-FRA",
					"user_email": "alice@example.com",
				},
			},
		})
	}))
	defer srv.Close()

	client := cloudflare.NewClient(srv.URL, "test-token", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	src := NewAccessRequestsSource(client, store, "acc-1", config.EventSourceConfig{
		Enabled: true, Interval: 2 * time.Minute, InitialLookback: time.Hour, Limit: 500,
	}, nil)

	events, metrics, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	ev := events[0]
	if ev.Dataset != "access" || ev.RayID != "aabbccddeeff0011" || ev.Severity != "warn" {
		t.Fatalf("unexpected access event: %+v", ev)
	}
	if ev.Attributes["user.email"] != "alice@example.com" || ev.Attributes["access.allowed"] != false ||
		ev.Attributes["access.app_uid"] != "app-xyz" || ev.Attributes["client.ip"] != "198.51.100.5" ||
		ev.Attributes["client.country"] != "DE" || ev.Attributes["access.action"] != "login" {
		t.Fatalf("unexpected access attributes: %+v", ev.Attributes)
	}
	if len(metrics) != 1 || metrics[0].Name != "cloudflare_access_requests_total" ||
		metrics[0].Labels["allowed"] != "false" || metrics[0].Labels["app_uid"] != "app-xyz" || metrics[0].Value != 1 {
		t.Fatalf("unexpected access metrics: %+v", metrics)
	}
}

func TestAuditLogsSource(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/accounts/acc-1/audit_logs" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result": []map[string]any{
				{
					"id":        "audit-1",
					"when":      "2026-04-01T12:00:00Z",
					"interface": "API",
					"action":    map[string]any{"type": "update", "result": true},
					"actor":     map[string]any{"email": "admin@example.com"},
					"resource":  map[string]any{"type": "DNS_record", "id": "rec-42"},
				},
			},
		})
	}))
	defer srv.Close()

	client := cloudflare.NewClient(srv.URL, "test-token", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	src := NewAuditLogsSource(client, store, "acc-1", config.EventSourceConfig{
		Enabled: true, Interval: 5 * time.Minute, InitialLookback: time.Hour, Limit: 200,
	}, nil)

	events, metrics, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(events) != 1 || events[0].Dataset != "audit" {
		t.Fatalf("unexpected audit events: %+v", events)
	}
	attrs := events[0].Attributes
	if attrs["audit.id"] != "audit-1" || attrs["audit.action"] != "update" ||
		attrs["audit.interface"] != "API" || attrs["actor.email"] != "admin@example.com" ||
		attrs["resource.type"] != "DNS_record" || attrs["resource.id"] != "rec-42" {
		t.Fatalf("unexpected audit attrs: %+v", attrs)
	}
	if len(metrics) != 1 || metrics[0].Name != "cloudflare_audit_events_total" ||
		metrics[0].Labels["action"] != "update" || metrics[0].Labels["interface"] != "API" {
		t.Fatalf("unexpected audit metrics: %+v", metrics)
	}
}

func TestTunnelStatusSource(t *testing.T) {
	ctx := context.Background()
	var pollCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/accounts/acc-1/cfd_tunnel" || r.URL.Query().Get("is_deleted") != "false" {
			t.Errorf("unexpected tunnel request: %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		n := pollCount.Add(1)
		status := "healthy"
		conns := []map[string]any{
			{"id": "c1", "colo_name": "IAD", "client_version": "2026.2.0"},
			{"id": "c2", "colo_name": "IAD", "client_version": "2026.2.0"},
		}
		if n == 3 {
			status = "degraded"
			conns = conns[:1]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result": []map[string]any{
				{
					"id":          "tun-1",
					"name":        "hurricane",
					"status":      status,
					"connections": conns,
				},
			},
		})
	}))
	defer srv.Close()

	client := cloudflare.NewClient(srv.URL, "test-token", 5*time.Second)
	src := NewTunnelStatusSource(client, "acc-1", config.IntervalSourceConfig{
		Enabled: true, Interval: time.Minute,
	}, nil)

	// Poll 1: initial discovery emits 1 tunnel LogEvent + 2 gauges.
	events1, metrics1, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll 1: %v", err)
	}
	if len(events1) != 1 || events1[0].Dataset != "tunnel" {
		t.Fatalf("expected 1 discovery event, got %+v", events1)
	}
	if len(metrics1) != 2 {
		t.Fatalf("expected 2 gauge samples, got %+v", metrics1)
	}
	for _, m := range metrics1 {
		if m.Type != model.MetricGauge {
			t.Fatalf("expected gauge, got %+v", m)
		}
		if m.Name == "cloudflare_tunnel_up" {
			if m.Value != 1 {
				t.Fatalf("expected tunnel_up=1, got %v", m.Value)
			}
			if _, hasStatus := m.Labels["status"]; hasStatus {
				t.Fatalf("cloudflare_tunnel_up must not have status label, got %+v", m.Labels)
			}
			if m.Labels["account"] != "acc-1" || m.Labels["tunnel_name"] != "hurricane" {
				t.Fatalf("unexpected tunnel_up labels: %+v", m.Labels)
			}
		}
		if m.Name == "cloudflare_tunnel_connections" && (m.Value != 2 || m.Labels["colo"] != "IAD") {
			t.Fatalf("unexpected connections gauge: %+v", m)
		}
	}

	// Poll 2: unchanged state emits 0 log events, still emits gauges.
	events2, metrics2, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll 2: %v", err)
	}
	if len(events2) != 0 || len(metrics2) != 2 {
		t.Fatalf("expected 0 events and 2 gauges on unchanged poll, got %d / %d", len(events2), len(metrics2))
	}

	// Poll 3: degraded state + dropped connection emits 1 warn event and tunnel_up=0.
	events3, metrics3, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll 3: %v", err)
	}
	if len(events3) != 1 || events3[0].Severity != "warn" {
		t.Fatalf("expected 1 warn change event, got %+v", events3)
	}
	for _, m := range metrics3 {
		if m.Name == "cloudflare_tunnel_up" && m.Value != 0 {
			t.Fatalf("expected tunnel_up=0 when degraded, got %v", m.Value)
		}
	}
}

func TestDNSAnalyticsSource(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"viewer": map[string]any{
					"zones": []map[string]any{
						{
							"dnsAnalyticsAdaptiveGroups": []map[string]any{
								{
									"count":      150,
									"dimensions": map[string]any{"queryType": "A", "responseCode": "NOERROR"},
								},
							},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	client := cloudflare.NewClient(srv.URL, "test-token", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	src := NewDNSAnalyticsSource(client, store, []config.ZoneConfig{{ID: "z1", Name: "example.com"}}, config.WindowSourceConfig{
		Enabled: true, Interval: 5 * time.Minute, Lag: 2 * time.Minute,
	}, nil)

	_, metrics, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(metrics) != 1 || metrics[0].Name != "cloudflare_zone_dns_queries_total" ||
		metrics[0].Labels["query_type"] != "A" || metrics[0].Labels["response_code"] != "NOERROR" || metrics[0].Value != 150 {
		t.Fatalf("unexpected dns metrics: %+v", metrics)
	}
}

func TestHTTP1mSourceCapabilityGating(t *testing.T) {
	ctx := context.Background()
	var dataPolls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		zoneTag, _ := req.Variables["zoneTag"].(string)

		if strings.Contains(req.Query, "settings") {
			enabled := zoneTag == "z-pro"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"viewer": map[string]any{
						"zones": []map[string]any{
							{
								"settings": map[string]any{
									"httpRequests1mGroups": map[string]any{"enabled": enabled},
								},
							},
						},
					},
				},
			})
			return
		}

		dataPolls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"viewer": map[string]any{
					"zones": []map[string]any{
						{
							"httpRequests1mGroups": []map[string]any{
								{
									"sum": map[string]any{
										"responseStatusMap": []map[string]any{
											{"edgeResponseStatus": 200, "requests": 99},
											{"edgeResponseStatus": 404, "requests": 3},
										},
									},
								},
							},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	client := cloudflare.NewClient(srv.URL, "test-token", 5*time.Second)
	store := checkpoint.NewMemoryStore()
	zones := []config.ZoneConfig{
		{ID: "z-free", Name: "free.example.com"},
		{ID: "z-pro", Name: "pro.example.com"},
	}
	src := NewHTTP1mSource(client, store, zones, config.WindowSourceConfig{
		Enabled: true, Interval: 2 * time.Minute, Lag: 2 * time.Minute,
	}, nil, nil)

	_, metrics, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if dataPolls.Load() != 1 {
		t.Fatalf("expected only Pro zone to be polled, got %d data polls", dataPolls.Load())
	}
	if len(metrics) != 2 {
		t.Fatalf("expected 2 status metrics for Pro zone, got %+v", metrics)
	}
	for _, m := range metrics {
		if m.Name != "cloudflare_zone_requests_1m_total" || m.Labels["zone"] != "pro.example.com" {
			t.Fatalf("unexpected http_1m metric: %+v", m)
		}
	}
}

type failingCheckpointStore struct {
	mu      sync.Mutex
	items   map[string]time.Time
	failSet bool
}

func newFailingCheckpointStore() *failingCheckpointStore {
	return &failingCheckpointStore{items: make(map[string]time.Time)}
}

func (s *failingCheckpointStore) Get(_ context.Context, key string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts, ok := s.items[key]
	return ts, ok
}

func (s *failingCheckpointStore) Set(_ context.Context, key string, ts time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failSet {
		return errors.New("disk full")
	}
	s.items[key] = ts
	return nil
}

func TestSourcesDeferCheckpointAndDedupeUntilCommit(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 4, 1, 12, 10, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/graphql":
			var req struct {
				Query string `json:"query"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			switch {
			case strings.Contains(req.Query, "firewallEventsAdaptive"):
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
			case strings.Contains(req.Query, "httpRequestsAdaptiveGroups"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
						"httpRequestsAdaptiveGroups": []map[string]any{{
							"count": 11,
							"dimensions": map[string]any{
								"clientRequestHTTPHost": "app.example.com", "clientCountryName": "US",
								"edgeResponseStatus": 200, "originResponseStatus": 200, "securityAction": "",
							},
						}},
					}}}},
				})
			case strings.Contains(req.Query, "dnsAnalyticsAdaptiveGroups"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
						"dnsAnalyticsAdaptiveGroups": []map[string]any{{
							"count": 5, "dimensions": map[string]any{"queryType": "A", "responseCode": "NOERROR"},
						}},
					}}}},
				})
			case strings.Contains(req.Query, "httpRequests1mGroups"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
						"httpRequests1mGroups": []map[string]any{{
							"sum": map[string]any{"responseStatusMap": []map[string]any{
								{"edgeResponseStatus": 200, "requests": 9},
							}},
						}},
					}}}},
				})
			}
		case "/accounts/acc-1/access/logs/access_requests":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{{
					"action": "login", "allowed": true, "app_uid": "app-1",
					"created_at": "2026-04-01T12:00:00Z", "ip_address": "198.51.100.5",
					"country": "US", "ray_id": "AABB1122-IAD", "user_email": "u@example.com",
				}},
			})
		case "/accounts/acc-1/audit_logs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "aud-1", "when": "2026-04-01T12:00:00Z", "interface": "API",
					"action":   map[string]any{"type": "update", "result": true},
					"actor":    map[string]any{"email": "a@example.com"},
					"resource": map[string]any{"type": "zone", "id": "z1"},
				}},
			})
		}
	}))
	defer srv.Close()

	client := cloudflare.NewClient(srv.URL, "tok", 5*time.Second)
	zones := []config.ZoneConfig{{ID: "z1", Name: "example.com"}}
	caps := map[string]*cloudflare.ZoneCapabilities{
		"z1": {HTTPRequests1mGroups: cloudflare.DatasetCapability{Enabled: true}},
	}

	assertEventSource := func(name, cpKey string, src Source) {
		t.Helper()
		store := srcStore(src)
		ev1, m1, err := src.Poll(ctx)
		if err != nil || len(ev1) != 1 || len(m1) != 1 {
			t.Fatalf("%s poll 1: err=%v ev=%d m=%d", name, err, len(ev1), len(m1))
		}
		if _, ok := store.Get(ctx, cpKey); ok {
			t.Fatalf("%s checkpoint %s mutated before Commit", name, cpKey)
		}
		// Second Poll without Commit must replay identical events (s.seen not mutated).
		ev2, m2, err := src.Poll(ctx)
		if err != nil || len(ev2) != 1 || len(m2) != 1 {
			t.Fatalf("%s poll 2 (uncommitted): err=%v ev=%d m=%d", name, err, len(ev2), len(m2))
		}
		if err := src.(Committer).Commit(ctx); err != nil {
			t.Fatalf("%s Commit: %v", name, err)
		}
		if _, ok := store.Get(ctx, cpKey); !ok {
			t.Fatalf("%s checkpoint %s missing after Commit", name, cpKey)
		}
		// Third Poll after Commit must deduplicate.
		ev3, m3, err := src.Poll(ctx)
		if err != nil || len(ev3) != 0 || len(m3) != 0 {
			t.Fatalf("%s poll 3 (committed): expected 0/0, got err=%v ev=%d m=%d", name, err, len(ev3), len(m3))
		}
	}

	assertWindowSource := func(name, cpKey string, src Source) {
		t.Helper()
		store := srcStore(src)
		_, m1, err := src.Poll(ctx)
		if err != nil || len(m1) != 1 {
			t.Fatalf("%s poll 1: err=%v m=%d", name, err, len(m1))
		}
		if _, ok := store.Get(ctx, cpKey); ok {
			t.Fatalf("%s checkpoint %s mutated before Commit", name, cpKey)
		}
		_, m2, err := src.Poll(ctx)
		if err != nil || len(m2) != 1 {
			t.Fatalf("%s poll 2 (uncommitted): err=%v m=%d", name, err, len(m2))
		}
		if err := src.(Committer).Commit(ctx); err != nil {
			t.Fatalf("%s Commit: %v", name, err)
		}
		if _, ok := store.Get(ctx, cpKey); !ok {
			t.Fatalf("%s checkpoint %s missing after Commit", name, cpKey)
		}
		_, m3, err := src.Poll(ctx)
		if err != nil || len(m3) != 0 {
			t.Fatalf("%s poll 3 (committed): expected 0 metrics, got err=%v m=%d", name, err, len(m3))
		}
	}

	fw := NewFirewallEventsSource(client, checkpoint.NewMemoryStore(), zones, config.EventSourceConfig{Interval: 2 * time.Minute, InitialLookback: time.Hour, Limit: 100}, nil)
	fw.now = func() time.Time { return fixedNow }
	assertEventSource("firewall_events", "firewall:z1", fw)

	acc := NewAccessRequestsSource(client, checkpoint.NewMemoryStore(), "acc-1", config.EventSourceConfig{Interval: 2 * time.Minute, InitialLookback: time.Hour, Limit: 100}, nil)
	acc.now = func() time.Time { return fixedNow }
	assertEventSource("access_requests", "access:acc-1", acc)

	aud := NewAuditLogsSource(client, checkpoint.NewMemoryStore(), "acc-1", config.EventSourceConfig{Interval: 5 * time.Minute, InitialLookback: time.Hour, Limit: 100}, nil)
	aud.now = func() time.Time { return fixedNow }
	assertEventSource("audit_logs", "audit:acc-1", aud)

	hg := NewHTTPGroupsSource(client, checkpoint.NewMemoryStore(), zones, config.HTTPGroupsSourceConfig{Interval: 2 * time.Minute, Lag: 2 * time.Minute, Limit: 100}, nil)
	hg.now = func() time.Time { return fixedNow }
	assertWindowSource("http_groups", "http_groups:z1", hg)

	dns := NewDNSAnalyticsSource(client, checkpoint.NewMemoryStore(), zones, config.WindowSourceConfig{Interval: 5 * time.Minute, Lag: 2 * time.Minute}, nil)
	dns.now = func() time.Time { return fixedNow }
	assertWindowSource("dns_analytics", "dns_analytics:z1", dns)

	h1m := NewHTTP1mSource(client, checkpoint.NewMemoryStore(), zones, config.WindowSourceConfig{Interval: 2 * time.Minute, Lag: 2 * time.Minute}, caps, nil)
	h1m.now = func() time.Time { return fixedNow }
	assertWindowSource("http_1m", "http_1m:z1", h1m)
}

func srcStore(src Source) checkpoint.Store {
	switch s := src.(type) {
	case *FirewallEventsSource:
		return s.store
	case *AccessRequestsSource:
		return s.store
	case *AuditLogsSource:
		return s.store
	case *HTTPGroupsSource:
		return s.store
	case *DNSAnalyticsSource:
		return s.store
	case *HTTP1mSource:
		return s.store
	default:
		return nil
	}
}

func TestTunnelStatusSource_DefersPrevUntilCommit(t *testing.T) {
	ctx := context.Background()
	var status atomic.Value
	status.Store("healthy")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result": []map[string]any{{
				"id":          "tun-1",
				"name":        "hurricane",
				"status":      status.Load().(string),
				"connections": []map[string]any{{"id": "c1", "colo_name": "IAD", "client_version": "2026.2.0"}},
			}},
		})
	}))
	defer srv.Close()

	src := NewTunnelStatusSource(cloudflare.NewClient(srv.URL, "tok", 5*time.Second), "acc-1", config.IntervalSourceConfig{Interval: time.Minute}, nil)

	// Poll 1 without Commit: discovery event re-emits on Poll 2.
	ev1, _, err := src.Poll(ctx)
	if err != nil || len(ev1) != 1 {
		t.Fatalf("Poll 1: err=%v ev=%d", err, len(ev1))
	}
	ev2, _, err := src.Poll(ctx)
	if err != nil || len(ev2) != 1 {
		t.Fatalf("Poll 2 without Commit must re-emit discovery event, got err=%v ev=%d", err, len(ev2))
	}
	if err := src.Commit(ctx); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Now transition to degraded without committing; state-change event must re-emit until Commit.
	status.Store("degraded")
	ev3, _, err := src.Poll(ctx)
	if err != nil || len(ev3) != 1 || ev3[0].Severity != "warn" {
		t.Fatalf("Poll 3 degraded: err=%v ev=%+v", err, ev3)
	}
	ev4, _, err := src.Poll(ctx)
	if err != nil || len(ev4) != 1 || ev4[0].Severity != "warn" {
		t.Fatalf("Poll 4 without Commit must re-emit degraded event, got err=%v ev=%+v", err, ev4)
	}
	if err := src.Commit(ctx); err != nil {
		t.Fatalf("Commit 2: %v", err)
	}
	ev5, _, err := src.Poll(ctx)
	if err != nil || len(ev5) != 0 {
		t.Fatalf("Poll 5 after Commit expected 0 events, got err=%v ev=%+v", err, ev5)
	}
}

func TestSourcesNoStalePendingStateOnFailedPollOrDiscard(t *testing.T) {
	ctx := context.Background()
	var mode atomic.Int32 // 0: z1 ok + z2 500; 1: z1 500 + z2 ok(empty); 2: z1 ok + z2 ok

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Variables map[string]any `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		zoneTag, _ := req.Variables["zoneTag"].(string)
		m := mode.Load()

		if (m == 0 && zoneTag == "z2") || (m == 1 && zoneTag == "z1") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var rows []map[string]any
		if zoneTag == "z1" {
			rows = []map[string]any{{
				"action": "block", "clientCountryName": "US", "clientIP": "203.0.113.10",
				"clientRequestHTTPHost": "app.example.com", "clientRequestHTTPMethodName": "GET",
				"clientRequestPath": "/admin", "datetime": "2026-04-01T12:00:00Z",
				"rayName": "8A1B2C3D4E5F6789-IAD", "source": "firewallCustom",
			}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
				"firewallEventsAdaptive": rows,
			}}}},
		})
	}))
	defer srv.Close()

	store := newFailingCheckpointStore()
	src := NewFirewallEventsSource(
		cloudflare.NewClient(srv.URL, "tok", 5*time.Second),
		store,
		[]config.ZoneConfig{{ID: "z1", Name: "z1.example.com"}, {ID: "z2", Name: "z2.example.com"}},
		config.EventSourceConfig{Interval: 2 * time.Minute, InitialLookback: time.Hour, Limit: 100},
		nil,
	)
	fixedNow := time.Date(2026, 4, 1, 12, 10, 0, 0, time.UTC)
	src.now = func() time.Time { return fixedNow }

	// Poll 1 (mode=0): z1 succeeds, z2 fails; omit Commit.
	ev1, _, err1 := src.Poll(ctx)
	if err1 == nil || len(ev1) != 1 {
		t.Fatalf("Poll 1: expected 1 event + z2 err, got ev=%d err=%v", len(ev1), err1)
	}

	// Poll 2 (mode=1): z1 fails, z2 idle-succeeds; Commit runs.
	// z1's pending checkpoint & seen from Poll 1 must NOT leak into Poll 2's Commit.
	mode.Store(1)
	_, _, err2 := src.Poll(ctx)
	if err2 == nil {
		t.Fatal("expected z1 error in Poll 2")
	}
	if err := src.Commit(ctx); err != nil {
		t.Fatalf("Commit after Poll 2: %v", err)
	}
	if _, ok := store.Get(ctx, "firewall:z1"); ok {
		t.Fatal("firewall:z1 checkpoint leaked from uncommitted Poll 1")
	}
	if _, ok := store.Get(ctx, "firewall:z2"); !ok {
		t.Fatal("firewall:z2 idle checkpoint should have committed")
	}

	// Poll 3 (mode=2): z1 still emits its event (wasn't marked seen), Discard clears staged state.
	mode.Store(2)
	ev3, _, err3 := src.Poll(ctx)
	if err3 != nil || len(ev3) != 1 {
		t.Fatalf("Poll 3: expected z1 event replay, got ev=%d err=%v", len(ev3), err3)
	}
	src.Discard()
	if err := src.Commit(ctx); err != nil {
		t.Fatalf("Commit after Discard: %v", err)
	}
	if _, ok := store.Get(ctx, "firewall:z1"); ok {
		t.Fatal("firewall:z1 should remain unset after Discard")
	}

	// Poll 4 with failing store: Commit returns error and clears pendingCheckpoints.
	store.failSet = true
	_, _, _ = src.Poll(ctx)
	if err := src.Commit(ctx); err == nil {
		t.Fatal("expected Commit error when store.Set fails")
	}
	store.failSet = false
	if err := src.Commit(ctx); err != nil {
		t.Fatalf("subsequent empty Commit failed: %v", err)
	}
	if _, ok := store.Get(ctx, "firewall:z1"); ok {
		t.Fatal("pendingCheckpoints should have been cleared on failing Commit")
	}
}

func TestHTTPGroupsSource_MaxHostsLifetimeCap(t *testing.T) {
	ctx := context.Background()
	var pollIdx atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx := pollIdx.Add(1)
		var rows []map[string]any
		mkRow := func(host string, count uint64) map[string]any {
			return map[string]any{
				"count": count,
				"dimensions": map[string]any{
					"clientRequestHTTPHost": host,
					"clientCountryName":     "US",
					"edgeResponseStatus":    200,
					"originResponseStatus":  200,
					"securityAction":        "",
				},
			}
		}
		if idx == 1 {
			rows = []map[string]any{
				mkRow("z-tie.example.com", 10),
				mkRow("a-tie.example.com", 10),
				mkRow("b.example.com", 50),
				mkRow("c.example.com", 5),
				mkRow("d.example.com", 5),
			}
		} else {
			rows = append(rows, mkRow("b.example.com", 1))
			for i := 1; i <= 20; i++ {
				rows = append(rows, mkRow(fmt.Sprintf("rand-%d.example.com", i), 999))
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
				"httpRequestsAdaptiveGroups": rows,
			}}}},
		})
	}))
	defer srv.Close()

	now := time.Date(2026, 4, 1, 12, 10, 0, 0, time.UTC)
	src := NewHTTPGroupsSource(
		cloudflare.NewClient(srv.URL, "tok", 5*time.Second),
		checkpoint.NewMemoryStore(),
		[]config.ZoneConfig{{ID: "z1", Name: "example.com"}},
		config.HTTPGroupsSourceConfig{Enabled: true, Interval: 2 * time.Minute, Lag: 2 * time.Minute, Limit: 1000, MaxHosts: 3},
		nil,
	)
	src.now = func() time.Time { return now }

	// Poll 1: admits b (50), a-tie (10), z-tie (10); folds c (5) + d (5) into _other_ (10).
	_, m1, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll 1: %v", err)
	}
	byHost1 := make(map[string]float64)
	var sum1 float64
	distinct := make(map[string]bool)
	for _, m := range m1 {
		h := m.Labels["http_host"]
		byHost1[h] += m.Value
		sum1 += m.Value
		distinct[h] = true
	}
	if sum1 != 80 {
		t.Fatalf("Poll 1 total = %v, want 80", sum1)
	}
	if byHost1["b.example.com"] != 50 || byHost1["a-tie.example.com"] != 10 ||
		byHost1["z-tie.example.com"] != 10 || byHost1["_other_"] != 10 || len(byHost1) != 4 {
		t.Fatalf("Poll 1 unexpected host breakdown: %+v", byHost1)
	}

	// Poll 2: rotating random-subdomain flood must NOT admit any rand-* host.
	now = now.Add(2 * time.Minute)
	_, m2, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll 2: %v", err)
	}
	byHost2 := make(map[string]float64)
	for _, m := range m2 {
		h := m.Labels["http_host"]
		byHost2[h] += m.Value
		distinct[h] = true
	}
	if byHost2["b.example.com"] != 1 || byHost2["_other_"] != 19980 || len(byHost2) != 2 {
		t.Fatalf("Poll 2 unexpected host breakdown: %+v", byHost2)
	}
	if len(distinct) != 4 {
		t.Fatalf("expected <= 4 distinct http_host labels over lifetime, got %d: %+v", len(distinct), distinct)
	}
}

func TestHTTPGroupsSource_PartialFillThenOverflow(t *testing.T) {
	ctx := context.Background()
	var pollIdx atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx := pollIdx.Add(1)
		mkRow := func(host string, count uint64) map[string]any {
			return map[string]any{
				"count": count,
				"dimensions": map[string]any{
					"clientRequestHTTPHost": host,
					"clientCountryName":     "US",
					"edgeResponseStatus":    200,
					"originResponseStatus":  200,
					"securityAction":        "",
				},
			}
		}
		var rows []map[string]any
		switch idx {
		case 1:
			rows = []map[string]any{mkRow("app.example.com", 10)}
		case 2:
			rows = []map[string]any{
				mkRow("b.example.com", 50),
				mkRow("c.example.com", 40),
				mkRow("d.example.com", 30),
				mkRow("e.example.com", 20),
				mkRow("f.example.com", 10),
			}
		default:
			rows = []map[string]any{mkRow("z-new.example.com", 999)}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
				"httpRequestsAdaptiveGroups": rows,
			}}}},
		})
	}))
	defer srv.Close()

	now := time.Date(2026, 4, 1, 12, 10, 0, 0, time.UTC)
	src := NewHTTPGroupsSource(
		cloudflare.NewClient(srv.URL, "tok", 5*time.Second),
		checkpoint.NewMemoryStore(),
		[]config.ZoneConfig{{ID: "z1", Name: "example.com"}},
		config.HTTPGroupsSourceConfig{Enabled: true, Interval: 2 * time.Minute, Lag: 2 * time.Minute, Limit: 1000, MaxHosts: 3},
		nil,
	)
	src.now = func() time.Time { return now }

	// Poll 1: fills 1/3 slots (app.example.com).
	_, m1, err := pollAndCommit(t, ctx, src)
	if err != nil || len(m1) != 1 || m1[0].Labels["http_host"] != "app.example.com" {
		t.Fatalf("Poll 1: err=%v m=%+v", err, m1)
	}

	// Poll 2: admits top 2 new hosts (b, c), folds d+e+f (30+20+10=60) into _other_.
	now = now.Add(2 * time.Minute)
	_, m2, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll 2: %v", err)
	}
	byHost2 := make(map[string]float64)
	for _, m := range m2 {
		byHost2[m.Labels["http_host"]] += m.Value
	}
	if byHost2["b.example.com"] != 50 || byHost2["c.example.com"] != 40 || byHost2["_other_"] != 60 || len(byHost2) != 3 {
		t.Fatalf("Poll 2 unexpected: %+v", byHost2)
	}

	// Poll 3: all 3 slots full -> z-new folds into _other_.
	now = now.Add(2 * time.Minute)
	_, m3, err := pollAndCommit(t, ctx, src)
	if err != nil || len(m3) != 1 || m3[0].Labels["http_host"] != "_other_" || m3[0].Value != 999 {
		t.Fatalf("Poll 3 unexpected: err=%v m=%+v", err, m3)
	}
}

func TestFirewallEventsSource_MaxHostsCapPreservesExactLogHost(t *testing.T) {
	ctx := context.Background()
	var pollIdx atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx := pollIdx.Add(1)
		mkEv := func(ray, host string) map[string]any {
			return map[string]any{
				"action":                      "block",
				"clientAsn":                   "13335",
				"clientCountryName":           "US",
				"clientIP":                    "203.0.113.10",
				"clientRequestHTTPHost":       host,
				"clientRequestHTTPMethodName": "GET",
				"clientRequestPath":           "/login",
				"datetime":                    "2026-04-01T12:00:00Z",
				"rayName":                     ray,
				"ruleId":                      "r1",
				"source":                      "firewallCustom",
				"userAgent":                   "bot",
			}
		}
		var rows []map[string]any
		if idx == 1 {
			rows = []map[string]any{
				mkEv("r1-IAD", "a.example.com"),
				mkEv("r2-IAD", "a.example.com"),
				mkEv("r3-IAD", "b.example.com"),
				mkEv("r4-IAD", "b.example.com"),
				mkEv("r5-IAD", "evil1.example.com"),
				mkEv("r6-IAD", "evil2.example.com"),
			}
		} else {
			for i := 1; i <= 5; i++ {
				rows = append(rows, mkEv(fmt.Sprintf("atk%d-IAD", i), fmt.Sprintf("atk-%d.example.com", i)))
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
				"firewallEventsAdaptive": rows,
			}}}},
		})
	}))
	defer srv.Close()

	src := NewFirewallEventsSource(
		cloudflare.NewClient(srv.URL, "tok", 5*time.Second),
		checkpoint.NewMemoryStore(),
		[]config.ZoneConfig{{ID: "z1", Name: "example.com"}},
		config.EventSourceConfig{Enabled: true, Interval: 2 * time.Minute, InitialLookback: time.Hour, Limit: 100, MaxHosts: 2},
		nil,
	)
	fixedNow := time.Date(2026, 4, 1, 12, 1, 0, 0, time.UTC)
	src.now = func() time.Time { return fixedNow }

	// Poll 1: 6 events -> 4 hosts, max_hosts=2 => a=2, b=2, _other_=2; logs keep exact hosts.
	ev1, m1, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll 1: %v", err)
	}
	if len(ev1) != 6 {
		t.Fatalf("expected 6 log events, got %d", len(ev1))
	}
	sawEvil1, sawEvil2 := false, false
	for _, ev := range ev1 {
		h, _ := ev.Attributes["http.host"].(string)
		if h == "evil1.example.com" && strings.Contains(ev.Message, "evil1.example.com") {
			sawEvil1 = true
		}
		if h == "evil2.example.com" && strings.Contains(ev.Message, "evil2.example.com") {
			sawEvil2 = true
		}
	}
	if !sawEvil1 || !sawEvil2 {
		t.Fatalf("expected exact evil1/evil2 hosts preserved in LogEvent attributes & message")
	}

	byHost1 := make(map[string]float64)
	for _, m := range m1 {
		byHost1[m.Labels["http_host"]] += m.Value
	}
	if byHost1["a.example.com"] != 2 || byHost1["b.example.com"] != 2 || byHost1["_other_"] != 2 || len(byHost1) != 3 {
		t.Fatalf("Poll 1 unexpected WAF host metrics: %+v", byHost1)
	}

	// Poll 2: rotating subdomains -> metrics all bucketed into _other_, logs keep exact atk-*.
	ev2, m2, err := pollAndCommit(t, ctx, src)
	if err != nil {
		t.Fatalf("Poll 2: %v", err)
	}
	if len(ev2) != 5 {
		t.Fatalf("expected 5 log events in Poll 2, got %d", len(ev2))
	}
	for i, ev := range ev2 {
		want := fmt.Sprintf("atk-%d.example.com", i+1)
		if ev.Attributes["http.host"] != want {
			t.Fatalf("Poll 2 event %d http.host = %v, want %s", i, ev.Attributes["http.host"], want)
		}
	}
	if len(m2) != 1 || m2[0].Labels["http_host"] != "_other_" || m2[0].Value != 5 {
		t.Fatalf("Poll 2 expected single _other_=5 sample, got %+v", m2)
	}
}

func TestHostLimiter_ReservedOtherHostDoesNotConsumeSlot(t *testing.T) {
	l := newHostLimiter(2)
	res := l.ResolveAll(map[string]float64{
		"_other_":       1000,
		"a.example.com": 10,
		"b.example.com": 5,
		"c.example.com": 1,
	})
	if res["_other_"] != "_other_" || res["a.example.com"] != "a.example.com" ||
		res["b.example.com"] != "b.example.com" || res["c.example.com"] != "_other_" {
		t.Fatalf("unexpected ResolveAll mapping: %+v", res)
	}
	if len(l.admitted) != 2 {
		t.Fatalf("admitted len = %d, want 2 (reserved _other_ must not consume a slot)", len(l.admitted))
	}
}

func TestSources_CommitHostsLocksAllowSetWithoutAdvancingCheckpoints(t *testing.T) {
	ctx := context.Background()
	var pollIdx atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx := pollIdx.Add(1)
		var req struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.Contains(req.Query, "httpRequestsAdaptiveGroups") {
			rows := []map[string]any{
				{
					"count": 10,
					"dimensions": map[string]any{
						"clientRequestHTTPHost": fmt.Sprintf("hg-%d-a.example.com", idx),
						"clientCountryName":     "US",
						"edgeResponseStatus":    200,
						"originResponseStatus":  200,
						"securityAction":        "",
					},
				},
				{
					"count": 8,
					"dimensions": map[string]any{
						"clientRequestHTTPHost": fmt.Sprintf("hg-%d-b.example.com", idx),
						"clientCountryName":     "US",
						"edgeResponseStatus":    200,
						"originResponseStatus":  200,
						"securityAction":        "",
					},
				},
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
					"httpRequestsAdaptiveGroups": rows,
				}}}},
			})
			return
		}
		rows := []map[string]any{
			{
				"action": "block", "clientCountryName": "US", "clientIP": "203.0.113.10",
				"clientRequestHTTPHost":       fmt.Sprintf("fw-%d-a.example.com", idx),
				"clientRequestHTTPMethodName": "GET", "clientRequestPath": "/a",
				"datetime": "2026-04-01T12:00:00Z", "rayName": fmt.Sprintf("r%d-a-IAD", idx),
				"source": "firewallCustom",
			},
			{
				"action": "block", "clientCountryName": "US", "clientIP": "203.0.113.11",
				"clientRequestHTTPHost":       fmt.Sprintf("fw-%d-b.example.com", idx),
				"clientRequestHTTPMethodName": "GET", "clientRequestPath": "/b",
				"datetime": "2026-04-01T12:00:01Z", "rayName": fmt.Sprintf("r%d-b-IAD", idx),
				"source": "firewallCustom",
			},
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
				"firewallEventsAdaptive": rows,
			}}}},
		})
	}))
	defer srv.Close()

	client := cloudflare.NewClient(srv.URL, "tok", 5*time.Second)
	zones := []config.ZoneConfig{{ID: "z1", Name: "example.com"}}
	fixedNow := time.Date(2026, 4, 1, 12, 10, 0, 0, time.UTC)

	// HTTPGroupsSource: CommitHosts + Discard keeps checkpoint unset while locking Poll 1 hosts.
	hgStore := checkpoint.NewMemoryStore()
	hg := NewHTTPGroupsSource(client, hgStore, zones, config.HTTPGroupsSourceConfig{
		Interval: 2 * time.Minute, Lag: 2 * time.Minute, Limit: 100, MaxHosts: 2,
	}, nil)
	hg.now = func() time.Time { return fixedNow }

	_, m1, err := hg.Poll(ctx)
	if err != nil || len(m1) != 2 {
		t.Fatalf("hg Poll 1: err=%v m=%+v", err, m1)
	}
	hg.CommitHosts()
	hg.Discard()
	if _, ok := hgStore.Get(ctx, "http_groups:z1"); ok {
		t.Fatal("http_groups checkpoint must remain unset after CommitHosts + Discard")
	}

	// Poll 2 returns two new hosts -> must fold into _other_ because MaxHosts=2 slots are locked.
	_, m2, err := hg.Poll(ctx)
	if err != nil || len(m2) != 1 || m2[0].Labels["http_host"] != "_other_" || m2[0].Value != 18 {
		t.Fatalf("hg Poll 2 expected single _other_=18 sample, got err=%v m=%+v", err, m2)
	}

	// FirewallEventsSource: CommitHosts + Discard keeps checkpoint & seen unset while locking Poll 1 hosts.
	fwStore := checkpoint.NewMemoryStore()
	fw := NewFirewallEventsSource(client, fwStore, zones, config.EventSourceConfig{
		Interval: 2 * time.Minute, InitialLookback: time.Hour, Limit: 100, MaxHosts: 2,
	}, nil)
	fw.now = func() time.Time { return fixedNow }

	ev1, fm1, err := fw.Poll(ctx)
	if err != nil || len(ev1) != 2 || len(fm1) != 2 {
		t.Fatalf("fw Poll 1: err=%v ev=%d m=%d", err, len(ev1), len(fm1))
	}
	fw.CommitHosts()
	fw.Discard()
	if _, ok := fwStore.Get(ctx, "firewall:z1"); ok {
		t.Fatal("firewall checkpoint must remain unset after CommitHosts + Discard")
	}

	ev2, fm2, err := fw.Poll(ctx)
	if err != nil || len(ev2) != 2 {
		t.Fatalf("fw Poll 2 expected 2 events (seen rolled back), got err=%v ev=%d", err, len(ev2))
	}
	if len(fm2) != 1 || fm2[0].Labels["http_host"] != "_other_" || fm2[0].Value != 2 {
		t.Fatalf("fw Poll 2 expected single _other_=2 sample, got %+v", fm2)
	}
}
