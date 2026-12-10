package health

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestTrackerLivenessAndReadinessTransitions(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tr := NewTracker()
	tr.nowFunc = func() time.Time { return now }

	// 1. PhaseStarting: /healthz -> 200 starting, /readyz -> 503 starting.
	code, env := tr.Snapshot(now).Liveness()
	if code != http.StatusOK || env.Status != "starting" || env.Phase != PhaseStarting {
		t.Fatalf("starting liveness = (%d, %+v)", code, env)
	}
	code, env = tr.Snapshot(now).Readiness()
	if code != http.StatusServiceUnavailable || env.Status != "starting" {
		t.Fatalf("starting readiness = (%d, %+v)", code, env)
	}

	// 2. PhaseDiscoveryFailed: both -> 503 unhealthy reason=discovery_failed.
	tr.SetPhase(PhaseDiscoveryFailed)
	code, env = tr.Snapshot(now).Liveness()
	if code != http.StatusServiceUnavailable || env.Status != "unhealthy" || env.Reason != "discovery_failed" {
		t.Fatalf("discovery_failed liveness = (%d, %+v)", code, env)
	}
	code, env = tr.Snapshot(now).Readiness()
	if code != http.StatusServiceUnavailable || env.Status != "unhealthy" || env.Reason != "discovery_failed" {
		t.Fatalf("discovery_failed readiness = (%d, %+v)", code, env)
	}

	// 3. PhaseRunning with 0 sources: both -> 503 unhealthy reason=no_active_sources.
	tr.SetPhase(PhaseRunning)
	code, env = tr.Snapshot(now).Liveness()
	if code != http.StatusServiceUnavailable || env.Status != "unhealthy" || env.Reason != "no_active_sources" {
		t.Fatalf("no_active_sources liveness = (%d, %+v)", code, env)
	}
	code, env = tr.Snapshot(now).Readiness()
	if code != http.StatusServiceUnavailable || env.Status != "unhealthy" || env.Reason != "no_active_sources" {
		t.Fatalf("no_active_sources readiness = (%d, %+v)", code, env)
	}

	// 4. Register 2 sources before first poll: /healthz 200 ok, /readyz 503 starting.
	tr.RegisterSources([]SourceSpec{
		{Name: "firewall_events", Interval: 2 * time.Minute},
		{Name: "tunnel_status", Interval: time.Minute},
	})
	code, env = tr.Snapshot(now).Liveness()
	if code != http.StatusOK || env.Status != "ok" || env.Sources["firewall_events"].Status != "starting" {
		t.Fatalf("registered liveness = (%d, %+v)", code, env)
	}
	code, env = tr.Snapshot(now).Readiness()
	if code != http.StatusServiceUnavailable || env.Status != "starting" {
		t.Fatalf("pre-poll readiness = (%d, %+v)", code, env)
	}

	// 5. Boot-time immediate error on one source while other succeeds -> /readyz 503 degraded, /healthz 200 degraded.
	tr.RecordPoll("firewall_events", ErrorNone)
	tr.RecordPoll("tunnel_status", ErrorAuth)
	code, env = tr.Snapshot(now).Liveness()
	if code != http.StatusOK || env.Status != "degraded" {
		t.Fatalf("partial error liveness = (%d, %+v)", code, env)
	}
	code, env = tr.Snapshot(now).Readiness()
	if code != http.StatusServiceUnavailable || env.Status != "degraded" {
		t.Fatalf("boot auth error readiness = (%d, %+v)", code, env)
	}
	if got := tr.UnhealthySources(); !reflect.DeepEqual(got, []string{"tunnel_status"}) {
		t.Fatalf("UnhealthySources = %v, want [tunnel_status]", got)
	}

	// 6. Both sources succeed -> both 200 ok.
	tr.RecordPoll("tunnel_status", ErrorNone)
	code, env = tr.Snapshot(now).Liveness()
	if code != http.StatusOK || env.Status != "ok" {
		t.Fatalf("healthy liveness = (%d, %+v)", code, env)
	}
	code, env = tr.Snapshot(now).Readiness()
	if code != http.StatusOK || env.Status != "ok" {
		t.Fatalf("healthy readiness = (%d, %+v)", code, env)
	}
	if len(tr.UnhealthySources()) != 0 {
		t.Fatalf("expected no unhealthy sources, got %v", tr.UnhealthySources())
	}

	// 7. All sources failing -> /healthz 200 degraded (no crash loop), /readyz 503 unhealthy.
	tr.RecordPoll("firewall_events", ErrorPoll)
	tr.RecordPoll("tunnel_status", ErrorRateLimited)
	code, env = tr.Snapshot(now).Liveness()
	if code != http.StatusOK || env.Status != "degraded" {
		t.Fatalf("all-failing liveness = (%d, %+v)", code, env)
	}
	code, env = tr.Snapshot(now).Readiness()
	if code != http.StatusServiceUnavailable || env.Status != "unhealthy" || env.Reason != "all_sources_failing" {
		t.Fatalf("all-failing readiness = (%d, %+v)", code, env)
	}

	// 8. Staleness detection (> max(3*interval, 5m) = 6m for firewall_events, 5m for tunnel_status).
	tr.RecordPoll("firewall_events", ErrorNone)
	tr.RecordPoll("tunnel_status", ErrorNone)
	staleNow := now.Add(6*time.Minute + time.Second)
	code, env = tr.Snapshot(staleNow).Readiness()
	if code != http.StatusServiceUnavailable || env.Status != "degraded" || env.Reason != "source_stale" {
		t.Fatalf("stale readiness = (%d, %+v)", code, env)
	}
}

func TestNeverSucceededSourceStalenessFromPhaseRunningAt(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tr := NewTracker()
	tr.nowFunc = func() time.Time { return start }
	tr.RegisterSources([]SourceSpec{
		{Name: "fast", Interval: time.Minute},
		{Name: "stuck", Interval: time.Minute},
	})
	tr.SetPhase(PhaseRunning)
	tr.RecordPoll("fast", ErrorNone)

	// Within 5m: ready (fast succeeded, stuck has not failed yet).
	code, env := tr.Snapshot(start.Add(2 * time.Minute)).Readiness()
	if code != http.StatusOK || env.Status != "ok" {
		t.Fatalf("within threshold readiness = (%d, %+v)", code, env)
	}

	// Advance fast's success, but stuck never succeeded and >5m elapsed since phaseRunningAt.
	later := start.Add(5*time.Minute + time.Second)
	tr.nowFunc = func() time.Time { return later }
	tr.RecordPoll("fast", ErrorNone)
	code, env = tr.Snapshot(later).Readiness()
	if code != http.StatusServiceUnavailable || env.Status != "degraded" || env.Reason != "source_stale" {
		t.Fatalf("stuck source staleness readiness = (%d, %+v)", code, env)
	}
}

func TestServerEndpointsMethodsAndMetricsMount(t *testing.T) {
	t.Parallel()

	tr := NewTracker()
	tr.RegisterSources([]SourceSpec{{Name: "dns_analytics", Interval: 5 * time.Minute}})
	tr.SetPhase(PhaseRunning)
	tr.RecordPoll("dns_analytics", ErrorNone)

	srv := NewServer("127.0.0.1:0", tr)
	srv.MountMetrics("/custom-metrics", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# TYPE test gauge\ntest 1\n"))
	}))

	h := srv.Handler()

	// GET /healthz
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d", rec.Code)
	}
	var env HealthEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode /healthz: %v", err)
	}
	if env.Status != "ok" || env.Sources["dns_analytics"].Successes != 1 {
		t.Errorf("unexpected /healthz body: %+v", env)
	}

	// HEAD /readyz
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/readyz", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD /readyz code=%d bodyLen=%d", rec.Code, rec.Body.Len())
	}

	// POST /healthz -> 405
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz = %d, want 405", rec.Code)
	}

	// POST /readyz -> 405
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/readyz", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /readyz = %d, want 405", rec.Code)
	}

	// Mounted /custom-metrics
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/custom-metrics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "test 1") {
		t.Errorf("GET /custom-metrics = (%d, %q)", rec.Code, rec.Body.String())
	}
}

func TestServerMountMetricsHealthPathsGuard(t *testing.T) {
	t.Parallel()

	for _, conflictPath := range []string{"/healthz", "healthz", "/readyz", "readyz"} {
		conflictPath := conflictPath
		t.Run(conflictPath, func(t *testing.T) {
			t.Parallel()
			tr := NewTracker()
			tr.SetPhase(PhaseStarting)
			srv := NewServer("127.0.0.1:0", tr)
			srv.MountMetrics(conflictPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusTeapot)
			}))

			// Also verify Handler() itself guards even if metricsPath were set directly.
			srv.mu.Lock()
			srv.metricsPath = "/" + strings.TrimPrefix(conflictPath, "/")
			srv.metricsH = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusTeapot)
			})
			srv.mu.Unlock()

			h := srv.Handler()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("GET /healthz = %d, want 200", rec.Code)
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("GET /readyz = %d, want 503", rec.Code)
			}
		})
	}
}

func TestResolveLocalHealthURLs(t *testing.T) {
	t.Parallel()

	cases := []struct {
		addr    string
		want    []string
		wantErr bool
	}{
		{":9108", []string{"http://127.0.0.1:9108/healthz", "http://[::1]:9108/healthz"}, false},
		{"0.0.0.0:9108", []string{"http://127.0.0.1:9108/healthz"}, false},
		{"[::]:9108", []string{"http://[::1]:9108/healthz"}, false},
		{"127.0.0.1:8080", []string{"http://127.0.0.1:8080/healthz"}, false},
		{"[::1]:8080", []string{"http://[::1]:8080/healthz"}, false},
		{"", nil, true},
		{"not-host-port", nil, true},
		{"127.0.0.1:", nil, true},
	}
	for _, tc := range cases {
		got, err := ResolveLocalHealthURLs(tc.addr)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ResolveLocalHealthURLs(%q) expected error, got %v", tc.addr, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ResolveLocalHealthURLs(%q) unexpected error: %v", tc.addr, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ResolveLocalHealthURLs(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestServerStartAndRunHealthcheckBypassesProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")

	tr := NewTracker()
	tr.SetPhase(PhaseStarting)
	srv := NewServer("127.0.0.1:0", tr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- srv.Start(ctx)
	}()

	var addr string
	for range 50 {
		addr = srv.Addr()
		if addr != "127.0.0.1:0" && addr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if addr == "127.0.0.1:0" {
		t.Fatal("server did not bind ephemeral port")
	}

	srv.mu.RLock()
	httpSrv := srv.server
	srv.mu.RUnlock()
	if httpSrv == nil {
		t.Fatal("expected internal http.Server to be initialized")
	}
	if httpSrv.ReadHeaderTimeout != 5*time.Second ||
		httpSrv.ReadTimeout != 10*time.Second ||
		httpSrv.WriteTimeout != 30*time.Second ||
		httpSrv.IdleTimeout != 60*time.Second {
		t.Fatalf("unexpected server timeouts: readHeader=%v read=%v write=%v idle=%v",
			httpSrv.ReadHeaderTimeout, httpSrv.ReadTimeout, httpSrv.WriteTimeout, httpSrv.IdleTimeout)
	}

	urls, err := ResolveLocalHealthURLs(addr)
	if err != nil {
		t.Fatalf("ResolveLocalHealthURLs: %v", err)
	}
	if err := RunHealthcheck(context.Background(), urls, 2*time.Second); err != nil {
		t.Fatalf("RunHealthcheck failed with unreachable HTTP_PROXY: %v", err)
	}

	// Switch to discovery_failed -> /healthz returns 503 -> RunHealthcheck fails.
	tr.SetPhase(PhaseDiscoveryFailed)
	if err := RunHealthcheck(context.Background(), urls, 2*time.Second); err == nil {
		t.Fatal("expected RunHealthcheck failure on 503 /healthz")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Server.Start returned error on cancel: %v", err)
	}
}
