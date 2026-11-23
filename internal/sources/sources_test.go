package sources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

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

	events, metrics, err := src.Poll(ctx)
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

	_, metrics, err := src.Poll(ctx)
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

	events, metrics, err := src.Poll(ctx)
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

	events, metrics, err := src.Poll(ctx)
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
	events1, metrics1, err := src.Poll(ctx)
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
		if m.Name == "cloudflare_tunnel_up" && m.Value != 1 {
			t.Fatalf("expected tunnel_up=1, got %v", m.Value)
		}
		if m.Name == "cloudflare_tunnel_connections" && (m.Value != 2 || m.Labels["colo"] != "IAD") {
			t.Fatalf("unexpected connections gauge: %+v", m)
		}
	}

	// Poll 2: unchanged state emits 0 log events, still emits gauges.
	events2, metrics2, err := src.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll 2: %v", err)
	}
	if len(events2) != 0 || len(metrics2) != 2 {
		t.Fatalf("expected 0 events and 2 gauges on unchanged poll, got %d / %d", len(events2), len(metrics2))
	}

	// Poll 3: degraded state + dropped connection emits 1 warn event and tunnel_up=0.
	events3, metrics3, err := src.Poll(ctx)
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

	_, metrics, err := src.Poll(ctx)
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

	_, metrics, err := src.Poll(ctx)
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
