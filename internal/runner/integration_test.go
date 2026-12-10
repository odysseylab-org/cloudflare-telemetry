package runner

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/health"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/sinks"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/sources"
)

func TestIntegration_FileStoreMultiDayDowntimeRecovery(t *testing.T) {
	ctx := context.Background()
	cpPath := filepath.Join(t.TempDir(), "checkpoints.json")
	store, err := checkpoint.NewFileStore(cpPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	// Simulate 4 days of downtime on a Free zone (24h NotOlderThan, 6h MaxDuration).
	now := time.Now().UTC().Truncate(time.Second)
	staleWM := now.Add(-96 * time.Hour)
	if err := store.Set(ctx, "http_groups:z1", staleWM); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(ctx, "firewall:z1", staleWM); err != nil {
		t.Fatal(err)
	}

	var (
		mu          sync.Mutex
		httpWindows [][2]string
		fwWindows   [][2]string
	)
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		since, _ := req.Variables["since"].(string)
		until, _ := req.Variables["until"].(string)

		switch {
		case strings.Contains(req.Query, "httpRequestsAdaptiveGroups"):
			mu.Lock()
			httpWindows = append(httpWindows, [2]string{since, until})
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
					"httpRequestsAdaptiveGroups": []map[string]any{{
						"count": 5,
						"dimensions": map[string]any{
							"clientRequestHTTPHost": "app.example.com:443",
							"clientCountryName":     "US",
							"edgeResponseStatus":    200,
							"originResponseStatus":  200,
							"securityAction":        "",
						},
					}},
				}}}},
			})
		case strings.Contains(req.Query, "firewallEventsAdaptive"):
			mu.Lock()
			fwWindows = append(fwWindows, [2]string{since, until})
			mu.Unlock()
			// Sparse historical slice: zero events returned.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
					"firewallEventsAdaptive": []map[string]any{},
				}}}},
			})
		}
	}))
	defer cfSrv.Close()

	client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
	prom := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	fanout := sinks.NewFanout(nil, []sinks.MetricSink{prom})
	cfg := &config.Config{
		Cloudflare: config.CloudflareConfig{
			APIToken: "tok", BaseURL: cfSrv.URL, Timeout: 5 * time.Second,
			Zones: []config.ZoneConfig{{ID: "z1", Name: "example.com"}},
		},
	}
	r := New(cfg, client, store, fanout, prom, slog.New(slog.NewTextHandler(io.Discard, nil)))

	caps := map[string]*cloudflare.ZoneCapabilities{
		"z1": {
			HTTPRequestsAdaptiveGroups: cloudflare.DatasetCapability{Enabled: true, MaxDuration: 6 * 3600, NotOlderThan: 24 * 3600},
			FirewallEventsAdaptive:     cloudflare.DatasetCapability{Enabled: true, MaxDuration: 6 * 3600, NotOlderThan: 24 * 3600},
		},
	}

	hg := sources.NewHTTPGroupsSource(client, store, cfg.Cloudflare.Zones, config.HTTPGroupsSourceConfig{
		Enabled: true, Interval: 2 * time.Minute, Lag: 2 * time.Minute, Limit: 1000,
	}, r.logger)
	hg.SetCapabilities(caps)
	hg.SetLossObserver(r.recordLossEvent)

	fw := sources.NewFirewallEventsSource(client, store, cfg.Cloudflare.Zones, config.FirewallEventsSourceConfig{
		Enabled: true, Interval: 2 * time.Minute, InitialLookback: 24 * time.Hour, Limit: 1000,
	}, r.logger)
	fw.SetCapabilities(caps)
	fw.SetLossObserver(r.recordLossEvent)

	// Poll 1: clamps stale 96h watermarks forward to ~24h-60s and slices to 6h.
	r.pollOnce(ctx, hg)
	r.pollOnce(ctx, fw)

	// Poll 2: must advance incrementally from end of slice 1 (including sparse firewall slice!).
	r.pollOnce(ctx, hg)
	r.pollOnce(ctx, fw)

	mu.Lock()
	defer mu.Unlock()
	if len(httpWindows) != 2 || len(fwWindows) != 2 {
		t.Fatalf("expected 2 sliced polls per source, got http=%d fw=%d", len(httpWindows), len(fwWindows))
	}
	if httpWindows[1][0] != httpWindows[0][1] {
		t.Errorf("http_groups slice 2 start %s != slice 1 end %s", httpWindows[1][0], httpWindows[0][1])
	}
	if fwWindows[1][0] != fwWindows[0][1] {
		t.Errorf("sparse firewall slice 2 start %s != slice 1 end %s", fwWindows[1][0], fwWindows[0][1])
	}

	// Verify checkpoints persisted cleanly to disk and window_clamped loss metric recorded.
	reloaded, err := checkpoint.NewFileStore(cpPath)
	if err != nil {
		t.Fatalf("reload FileStore: %v", err)
	}
	if wm, ok, _ := reloaded.Get(ctx, "firewall:z1"); !ok || !wm.After(staleWM) {
		t.Fatalf("expected reloaded firewall:z1 watermark > staleWM, got (%v, %v)", wm, ok)
	}
	rendered := prom.Render()
	for _, want := range []string{
		`cloudflare_telemetry_loss_events_total{reason="window_clamped",source="http_groups"} 1`,
		`cloudflare_telemetry_loss_events_total{reason="window_clamped",source="firewall_events"} 1`,
		`cloudflare_zone_requests_total{country="US",edge_status="200",http_host="app.example.com",reached_origin="true",security_action="",zone="example.com"} 10`,
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("Prometheus output missing %q\ngot:\n%s", want, rendered)
		}
	}
}

func TestIntegration_LokiCheckpointErrorDefersPollWithoutBackfill(t *testing.T) {
	ctx := context.Background()
	var cfHits atomic.Int32
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer cfSrv.Close()

	lokiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusGatewayTimeout)
		_, _ = w.Write([]byte("loki query timeout"))
	}))
	defer lokiSrv.Close()

	lokiStore, err := checkpoint.NewLokiStore(lokiSrv.URL, "cloudflare", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	// Cancel fetchCtx quickly so 3 attempts fail promptly without hanging test.
	prom := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	fanout := sinks.NewFanout(nil, []sinks.MetricSink{prom})
	cfg := &config.Config{
		Cloudflare: config.CloudflareConfig{
			APIToken: "tok", BaseURL: cfSrv.URL, Timeout: 2 * time.Second,
			Zones: []config.ZoneConfig{{ID: "z1", Name: "example.com"}},
		},
		Checkpoint: config.CheckpointConfig{Type: "loki", LokiURL: lokiSrv.URL, LokiJob: "cloudflare"},
	}
	client := cloudflare.NewClient(cfSrv.URL, "tok", 2*time.Second)
	r := New(cfg, client, lokiStore, fanout, prom, slog.New(slog.NewTextHandler(io.Discard, nil)))
	lokiStore.SetOpObserver(r.recordCheckpointOp)

	src := sources.NewFirewallEventsSource(client, lokiStore, cfg.Cloudflare.Zones, config.FirewallEventsSourceConfig{
		Enabled: true, Interval: 2 * time.Minute, InitialLookback: 24 * time.Hour, Limit: 100,
	}, r.logger)

	shortCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	r.pollOnce(shortCtx, src)

	if cfHits.Load() != 0 {
		t.Fatalf("expected 0 Cloudflare API calls (no 24h backfill) when Loki checkpoint errors, got %d", cfHits.Load())
	}
	rendered := prom.Render()
	if !strings.Contains(rendered, `cloudflare_telemetry_checkpoint_operations_total{op="get",status="error"} 1`) {
		t.Fatalf("expected checkpoint get error metric, got:\n%s", rendered)
	}
}

func TestIntegration_OptionalSinkFailureIsolatesCommitHealthAndCounters(t *testing.T) {
	ctx := context.Background()
	evTime := time.Now().UTC().Add(-30 * time.Second).Format(time.RFC3339)

	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"viewer": map[string]any{"zones": []map[string]any{{
				"firewallEventsAdaptive": []map[string]any{{
					"action": "block", "clientCountryName": "US", "clientIP": "203.0.113.10",
					"clientRequestHTTPHost": "app.example.com", "clientRequestHTTPMethodName": "GET",
					"clientRequestPath": "/login", "datetime": evTime,
					"rayName": "1122334455667788-IAD", "source": "firewallCustom",
				}},
			}}}},
		})
	}))
	defer cfSrv.Close()

	var lokiPushes atomic.Int32
	lokiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lokiPushes.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer lokiSrv.Close()

	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("webhook down"))
	}))
	defer webhookSrv.Close()

	lokiSink := sinks.NewLokiSink(config.LokiSinkConfig{Enabled: true, Endpoint: lokiSrv.URL}, lokiSrv.Client())
	webhookSink := sinks.NewWebhookSink(config.WebhookSinkConfig{Enabled: true, Endpoint: webhookSrv.URL})
	prom := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})

	fanout := sinks.NewFanout(nil, nil)
	fanout.AddLogSink(lokiSink, true)     // required: true
	fanout.AddLogSink(webhookSink, false) // required: false
	fanout.AddMetricSink(prom, true)

	store := checkpoint.NewMemoryStore()
	tracker := health.NewTracker()
	tracker.RegisterSources([]health.SourceSpec{{Name: "firewall_events", Interval: 2 * time.Minute}})
	tracker.SetPhase(health.PhaseRunning)

	cfg := &config.Config{
		Cloudflare: config.CloudflareConfig{
			APIToken: "tok", BaseURL: cfSrv.URL, Timeout: 5 * time.Second,
			Zones: []config.ZoneConfig{{ID: "z1", Name: "example.com"}},
		},
	}
	client := cloudflare.NewClient(cfSrv.URL, "tok", 5*time.Second)
	r := New(cfg, client, store, fanout, prom, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.SetHealthReporter(tracker)

	src := sources.NewFirewallEventsSource(client, store, cfg.Cloudflare.Zones, config.FirewallEventsSourceConfig{
		Enabled: true, Interval: 2 * time.Minute, InitialLookback: time.Hour, Limit: 100,
	}, r.logger)

	// Poll 1: webhook (required=false) fails, Loki + Prometheus succeed -> checkpoint commits!
	r.pollOnce(ctx, src)
	// Poll 2: already committed -> zero duplicate Loki pushes and zero Prometheus double-counting!
	r.pollOnce(ctx, src)

	if _, ok, _ := store.Get(ctx, "firewall:z1"); !ok {
		t.Fatal("checkpoint should have committed despite required=false webhook failure")
	}
	if lokiPushes.Load() != 1 {
		t.Fatalf("expected exactly 1 Loki push (no replay), got %d", lokiPushes.Load())
	}

	healthCode, healthEnv := tracker.Snapshot(time.Now()).Liveness()
	readyCode, readyEnv := tracker.Snapshot(time.Now()).Readiness()
	if healthCode != http.StatusOK || healthEnv.Status != "ok" || readyCode != http.StatusOK || readyEnv.Status != "ok" {
		t.Fatalf("optional sink failure must not degrade health/readiness: health=(%d,%+v) ready=(%d,%+v)", healthCode, healthEnv, readyCode, readyEnv)
	}

	rendered := prom.Render()
	for _, want := range []string{
		`cloudflare_zone_waf_events_total{action="block",country="US",http_host="app.example.com",source="firewallCustom",zone="example.com"} 1`,
		`cloudflare_telemetry_sink_deliveries_total{required="false",signal="logs",sink="webhook",status="error"} 1`,
		`cloudflare_telemetry_poll_errors_total{source="firewall_events"} 0`,
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("Prometheus output missing %q\ngot:\n%s", want, rendered)
		}
	}
}

func TestIntegration_Cloudflare503OutageSurvivalAndLivenessVsReadiness(t *testing.T) {
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("cloudflare 503 outage"))
	}))
	defer cfSrv.Close()

	cfg := &config.Config{
		Cloudflare: config.CloudflareConfig{
			APIToken: "tok", AccountID: "acc-1", BaseURL: cfSrv.URL, Timeout: 2 * time.Second,
		},
		Sources: config.SourcesConfig{
			TunnelStatus: config.IntervalSourceConfig{Enabled: true, Interval: 5 * time.Second},
		},
	}

	client := cloudflare.NewClient(cfSrv.URL, "tok", 2*time.Second)
	prom := sinks.NewPrometheusSink(config.PrometheusSinkConfig{Enabled: true})
	fanout := sinks.NewFanout(nil, []sinks.MetricSink{prom})
	tracker := health.NewTracker()

	r := New(cfg, client, checkpoint.NewMemoryStore(), fanout, prom, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.SetHealthReporter(tracker)
	r.jitterFn = func(string, time.Duration) time.Duration { return 0 }

	// Pre-register and initialize via a short poll cycle.
	tracker.RegisterSources([]health.SourceSpec{{Name: "tunnel_status", Interval: time.Minute}})
	prom.InitSources([]string{"tunnel_status"})
	prom.InitSinks(fanout.SinkSpecs())
	tracker.SetPhase(health.PhaseRunning)

	// Before first error, counter must already be pre-initialized to 0.
	if !strings.Contains(prom.Render(), `cloudflare_telemetry_poll_errors_total{source="tunnel_status"} 0`) {
		t.Fatalf("expected pre-initialized poll_errors_total=0:\n%s", prom.Render())
	}

	src := sources.NewTunnelStatusSource(client, "acc-1", cfg.Sources.TunnelStatus, r.logger)
	// Bound poll ctx so retries finish promptly.
	pollCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r.pollOnce(pollCtx, src)

	// /healthz MUST stay 200 ("degraded") so Docker does not crash-loop; /readyz MUST return 503!
	hCode, hEnv := tracker.Snapshot(time.Now()).Liveness()
	rCode, rEnv := tracker.Snapshot(time.Now()).Readiness()
	if hCode != http.StatusOK || hEnv.Status != "degraded" {
		t.Fatalf("/healthz = (%d, %+v), want (200, degraded)", hCode, hEnv)
	}
	if rCode != http.StatusServiceUnavailable || rEnv.Status != "unhealthy" {
		t.Fatalf("/readyz = (%d, %+v), want (503, unhealthy)", rCode, rEnv)
	}
	if !strings.Contains(prom.Render(), `cloudflare_telemetry_poll_errors_total{source="tunnel_status"} 1`) {
		t.Fatalf("expected poll_errors_total=1 after first 503:\n%s", prom.Render())
	}
}
