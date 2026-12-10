package runner

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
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

const (
	defaultDiscoveryAttempts  = 5
	defaultDiscoveryBaseDelay = 2 * time.Second
	defaultDeliveryTimeout    = 45 * time.Second
	defaultCommitTimeout      = 5 * time.Second
	maxStartupStagger         = 15 * time.Second
	maxFetchTimeout           = 3 * time.Minute
	maxTransientBackoff       = 10 * time.Minute
	maxAuthBackoff            = 15 * time.Minute
)

type pollIDContextKey struct{}

// MetricsRecorder captures self-telemetry metrics without coupling Runner to PrometheusSink.
type MetricsRecorder interface {
	InitSources(names []string)
	InitSinks(specs []sinks.SinkSpec)
	RecordSourcePoll(source string, events int, duration time.Duration, pollErr error, cycleOK bool)
	RecordSinkDelivery(ev sinks.DeliveryEvent)
	RecordCheckpointOp(op string, err error)
	RecordLossEvent(source, reason string, n float64)
}

// HealthReporter tracks collector lifecycle phase and per-source poll health.
type HealthReporter interface {
	RegisterSources(specs []health.SourceSpec)
	SetPhase(phase health.Phase)
	RecordPoll(source string, errClass health.ErrorClass)
	UnhealthySources() []string
}

// Runner coordinates zone discovery, capability probing, periodic source polling,
// and fanout dispatch to configured log and metric sinks.
type Runner struct {
	cfg     *config.Config
	client  *cloudflare.Client
	store   checkpoint.Store
	fanout  *sinks.Fanout
	metrics MetricsRecorder
	health  HealthReporter
	logger  *slog.Logger

	startedAt            time.Time
	eventsIngested       atomic.Int64
	sinkDeliveriesOK     atomic.Int64
	sinkDeliveriesFailed atomic.Int64
	pollSeq              atomic.Uint64

	activeSourcesMu   sync.RWMutex
	activeSourceCount int

	prevErrMu     sync.Mutex
	prevUnhealthy map[string]bool

	// Injectable hooks for deterministic, fast unit tests.
	jitterFn           func(source string, interval time.Duration) time.Duration
	discoveryBaseDelay time.Duration
	deliveryTimeout    time.Duration
	commitTimeout      time.Duration
}

// New constructs a Runner. metrics may be nil (including a typed-nil pointer,
// which is safely normalized to a true nil interface) if Prometheus is disabled.
func New(
	cfg *config.Config,
	client *cloudflare.Client,
	store checkpoint.Store,
	fanout *sinks.Fanout,
	metrics MetricsRecorder,
	logger *slog.Logger,
) *Runner {
	if logger == nil {
		logger = slog.Default()
	}
	if isNilInterface(metrics) {
		metrics = nil
	}
	r := &Runner{
		cfg:                cfg,
		client:             client,
		store:              store,
		fanout:             fanout,
		metrics:            metrics,
		health:             health.NewTracker(),
		logger:             logger,
		prevUnhealthy:      make(map[string]bool),
		jitterFn:           deterministicStagger,
		discoveryBaseDelay: defaultDiscoveryBaseDelay,
		deliveryTimeout:    defaultDeliveryTimeout,
		commitTimeout:      defaultCommitTimeout,
	}
	if r.fanout != nil {
		r.fanout.SetDeliveryObserver(r.observeSinkDelivery)
	}
	return r
}

// SetHealthReporter overrides the default in-memory health.Tracker.
func (r *Runner) SetHealthReporter(h HealthReporter) {
	if isNilInterface(h) {
		return
	}
	r.health = h
}

func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}

func (r *Runner) recordCheckpointOp(op string, err error) {
	if r.metrics != nil {
		r.metrics.RecordCheckpointOp(op, err)
	}
}

func (r *Runner) recordLossEvent(source, reason string, n float64) {
	if r.metrics != nil {
		r.metrics.RecordLossEvent(source, reason, n)
	}
}

func (r *Runner) observeSinkDelivery(ctx context.Context, ev sinks.DeliveryEvent) {
	if r.metrics != nil {
		r.metrics.RecordSinkDelivery(ev)
	}
	durationMs := ev.Duration.Milliseconds()
	log := r.logger
	if pid, ok := ctx.Value(pollIDContextKey{}).(string); ok && pid != "" {
		log = log.With("poll_id", pid)
	}

	if ev.Err != nil {
		r.sinkDeliveriesFailed.Add(1)
		log.Warn("sink delivery failed",
			"sink", ev.Sink,
			"signal", ev.Signal,
			"required", ev.Required,
			"events_attempted", ev.ItemCount,
			"duration_ms", durationMs,
			"status", "error",
			"error", ev.Err,
		)
		return
	}

	if ev.Signal == "logs" {
		r.sinkDeliveriesOK.Add(1)
	}
	if ev.Signal == "metrics" || ev.Sink == "prometheus" {
		log.Debug("sink delivery succeeded",
			"sink", ev.Sink,
			"signal", ev.Signal,
			"required", ev.Required,
			"items_sent", ev.ItemCount,
			"duration_ms", durationMs,
			"status", "ok",
		)
		return
	}
	log.Info("sink delivery succeeded",
		"sink", ev.Sink,
		"signal", ev.Signal,
		"required", ev.Required,
		"events_sent", ev.ItemCount,
		"duration_ms", durationMs,
		"status", "ok",
	)
}

// Run resolves zones, probes capabilities, pre-registers sources/sinks, starts
// all enabled sources, and blocks until ctx is canceled and workers exit cleanly.
func (r *Runner) Run(ctx context.Context) error {
	r.startedAt = time.Now()
	r.health.SetPhase(health.PhaseStarting)

	var (
		zones          []config.ZoneConfig
		caps           map[string]*cloudflare.ZoneCapabilities
		probeFallbacks []string
	)
	if r.cfg.AnyZoneSourceEnabled() {
		var err error
		zones, err = r.resolveZones(ctx)
		if err != nil || len(zones) == 0 {
			r.health.SetPhase(health.PhaseDiscoveryFailed)
			if err == nil {
				err = errors.New("no active cloudflare zones discovered for enabled zone sources")
			}
			r.logger.Error("zone discovery failed; cannot start enabled zone-scoped sources", "error", err)
			return fmt.Errorf("zone discovery: %w", err)
		}
		caps, probeFallbacks = r.probeCapabilities(ctx, zones)
	}

	// Wire zoneID -> zoneName and op observer directly on checkpoint.Store without wrapping it.
	if len(zones) > 0 {
		if zn, ok := r.store.(interface{ SetZoneNames(map[string]string) }); ok {
			zoneMap := make(map[string]string, len(zones))
			for _, z := range zones {
				zoneMap[z.ID] = z.Name
			}
			zn.SetZoneNames(zoneMap)
		}
	}
	if obs, ok := r.store.(interface{ SetOpObserver(func(string, error)) }); ok {
		obs.SetOpObserver(r.recordCheckpointOp)
	}

	activeSources := r.buildSources(zones, caps)

	sourceSpecs := make([]health.SourceSpec, 0, len(activeSources))
	sourceNames := make([]string, 0, len(activeSources))
	for _, src := range activeSources {
		sourceSpecs = append(sourceSpecs, health.SourceSpec{
			Name:     src.Name(),
			Interval: src.Interval(),
		})
		sourceNames = append(sourceNames, src.Name())
	}

	r.activeSourcesMu.Lock()
	r.activeSourceCount = len(activeSources)
	r.activeSourcesMu.Unlock()

	r.health.RegisterSources(sourceSpecs)
	if r.metrics != nil {
		r.metrics.InitSources(sourceNames)
		if r.fanout != nil {
			r.metrics.InitSinks(r.fanout.SinkSpecs())
		}
	}
	r.health.SetPhase(health.PhaseRunning)

	r.logStartupInventory(activeSources, zones, caps, probeFallbacks)

	if len(activeSources) == 0 {
		r.logger.Warn("no active sources scheduled; waiting for shutdown signal")
		<-ctx.Done()
		return nil
	}

	var wg sync.WaitGroup
	for _, src := range activeSources {
		wg.Add(1)
		go func(s sources.Source) {
			defer wg.Done()
			r.runSource(ctx, s)
		}(src)
	}

	if hbInterval := r.cfg.Logging.HeartbeatInterval; hbInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.runHeartbeat(ctx, hbInterval)
		}()
	}

	<-ctx.Done()
	r.logger.Info("shutting down runner")
	wg.Wait()
	return nil
}

func (r *Runner) logStartupInventory(
	activeSources []sources.Source,
	zones []config.ZoneConfig,
	caps map[string]*cloudflare.ZoneCapabilities,
	probeFallbacks []string,
) {
	sourceSummary := make([]string, 0, len(activeSources))
	for _, src := range activeSources {
		sourceSummary = append(sourceSummary, fmt.Sprintf("%s(%s)", src.Name(), src.Interval()))
	}

	var sinkSummary []string
	requiredCount := 0
	if r.fanout != nil {
		for _, sp := range r.fanout.SinkSpecs() {
			sinkSummary = append(sinkSummary, fmt.Sprintf("%s:%s(required=%t)", sp.Name, sp.Signal, sp.Required))
			if sp.Required {
				requiredCount++
			}
		}
	}

	proxyActive := os.Getenv("HTTP_PROXY") != "" || os.Getenv("HTTPS_PROXY") != "" ||
		os.Getenv("http_proxy") != "" || os.Getenv("https_proxy") != ""

	zoneCapsSummary := make([]string, 0, len(zones))
	for _, z := range zones {
		if c := caps[z.ID]; c != nil {
			zoneCapsSummary = append(zoneCapsSummary, fmt.Sprintf("%s(fw=%ds/%ds,http=%ds/%ds)",
				z.Name,
				c.FirewallEventsAdaptive.MaxDuration, c.FirewallEventsAdaptive.NotOlderThan,
				c.HTTPRequestsAdaptiveGroups.MaxDuration, c.HTTPRequestsAdaptiveGroups.NotOlderThan,
			))
		} else {
			zoneCapsSummary = append(zoneCapsSummary, fmt.Sprintf("%s(fallback=24h/24h)", z.Name))
		}
	}

	r.logger.Info("starting cloudflare-telemetry runner",
		"zones", len(zones),
		"sources", len(activeSources),
		"active_sources", sourceSummary,
		"sinks", sinkSummary,
		"checkpoint_type", r.cfg.Checkpoint.Type,
		"proxy_active", proxyActive,
		"zone_capabilities", zoneCapsSummary,
	)

	if r.fanout != nil && len(sinkSummary) > 0 && requiredCount == 0 {
		r.logger.Warn("zero registered sinks have required=true; sink outages will not block checkpoints or degrade readiness")
	}
	if r.cfg.Sinks.Syslog.Enabled && r.cfg.Sinks.Syslog.TLSInsecureSkipVerify {
		r.logger.Warn("tls_insecure_skip_verify is enabled on sinks.syslog; TLS certificate verification is disabled")
	}
	if r.cfg.Sinks.SplunkHEC.Enabled && r.cfg.Sinks.SplunkHEC.TLSInsecureSkipVerify {
		r.logger.Warn("tls_insecure_skip_verify is enabled on sinks.splunk_hec; TLS certificate verification is disabled")
	}
	if len(probeFallbacks) > 0 {
		r.logger.Warn("capability probe failed for zones; falling back to 24h maxDuration/notOlderThan bounds",
			"zones", probeFallbacks)
	}
	for _, w := range r.cfg.Warnings {
		r.logger.Warn("configuration warning", "detail", w)
	}
}

func (r *Runner) runHeartbeat(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.logHeartbeat()
		}
	}
}

func (r *Runner) logHeartbeat() {
	r.activeSourcesMu.RLock()
	sourcesTotal := r.activeSourceCount
	r.activeSourcesMu.RUnlock()

	unhealthy := r.health.UnhealthySources()
	sourcesHealthy := sourcesTotal - len(unhealthy)
	if sourcesHealthy < 0 {
		sourcesHealthy = 0
	}

	status := "healthy"
	if sourcesTotal == 0 {
		status = "unhealthy"
	} else if len(unhealthy) > 0 {
		status = "degraded"
	}

	r.logger.Info("system health heartbeat",
		"status", status,
		"uptime", time.Since(r.startedAt).Round(time.Second).String(),
		"sources_total", sourcesTotal,
		"sources_healthy", sourcesHealthy,
		"unhealthy_sources", unhealthy,
		"events_ingested_total", r.eventsIngested.Load(),
		"sink_deliveries_ok", r.sinkDeliveriesOK.Load(),
		"sink_deliveries_failed", r.sinkDeliveriesFailed.Load(),
	)
}

func (r *Runner) resolveZones(ctx context.Context) ([]config.ZoneConfig, error) {
	if len(r.cfg.Cloudflare.Zones) > 0 {
		return r.cfg.Cloudflare.Zones, nil
	}

	var lastErr error
	for attempt := 1; attempt <= defaultDiscoveryAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		discovered, err := r.client.DiscoverZones(ctx)
		if err == nil {
			zones := make([]config.ZoneConfig, 0, len(discovered))
			for _, z := range discovered {
				zones = append(zones, config.ZoneConfig{ID: z.ID, Name: z.Name})
				r.logger.Info("discovered cloudflare zone", "zone", z.Name, "zone_id", z.ID, "plan", z.Plan.Name)
			}
			return zones, nil
		}
		lastErr = err
		if attempt < defaultDiscoveryAttempts {
			delay := r.discoveryBaseDelay * time.Duration(1<<(attempt-1))
			r.logger.Warn("zone discovery attempt failed; retrying",
				"attempt", attempt,
				"max_attempts", defaultDiscoveryAttempts,
				"retry_in", delay.String(),
				"error", err,
			)
			if delay > 0 {
				t := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					t.Stop()
					return nil, ctx.Err()
				case <-t.C:
				}
			}
		}
	}
	return nil, lastErr
}

func (r *Runner) probeCapabilities(ctx context.Context, zones []config.ZoneConfig) (map[string]*cloudflare.ZoneCapabilities, []string) {
	caps := make(map[string]*cloudflare.ZoneCapabilities, len(zones))
	var fallbacks []string
	for _, z := range zones {
		c, err := r.client.ProbeZoneCapabilities(ctx, z.ID)
		if err != nil {
			r.logger.Warn("zone capabilities probe failed; assuming configured datasets are enabled with 24h fallback bounds",
				"zone", z.Name, "zone_id", z.ID, "error", err)
			fallbacks = append(fallbacks, z.Name)
			continue
		}
		caps[z.ID] = c
		r.logger.Info("probed zone capabilities",
			"zone", z.Name,
			"zone_id", z.ID,
			"firewall_events", c.FirewallEventsAdaptive.Enabled,
			"http_groups", c.HTTPRequestsAdaptiveGroups.Enabled,
			"http_1m", c.HTTPRequests1mGroups.Enabled,
			"dns_analytics", c.DNSAnalyticsAdaptiveGroups.Enabled,
		)
	}
	return caps, fallbacks
}

func (r *Runner) buildSources(zones []config.ZoneConfig, caps map[string]*cloudflare.ZoneCapabilities) []sources.Source {
	sc := r.cfg.Sources
	var active []sources.Source

	// Assign an in-memory checkpoint store to metric-only sources when checkpoint.type == "loki"
	// so they never issue 3 sequential Loki range queries for datasets that emit no logs.
	metricStore := r.store
	if strings.EqualFold(r.cfg.Checkpoint.Type, "loki") {
		metricStore = checkpoint.NewMemoryStore()
	}

	if sc.FirewallEvents.Enabled {
		eligible := filterZonesByCap(zones, caps, func(c *cloudflare.ZoneCapabilities) bool {
			return c.FirewallEventsAdaptive.Enabled
		})
		if len(eligible) > 0 {
			active = append(active, sources.NewFirewallEventsSource(r.client, r.store, eligible, sc.FirewallEvents, r.logger))
		} else {
			r.logger.Info("skipping firewall_events: no eligible zones enabled on plan")
		}
	}

	if sc.HTTPGroups.Enabled {
		eligible := filterZonesByCap(zones, caps, func(c *cloudflare.ZoneCapabilities) bool {
			return c.HTTPRequestsAdaptiveGroups.Enabled
		})
		if len(eligible) > 0 {
			active = append(active, sources.NewHTTPGroupsSource(r.client, metricStore, eligible, sc.HTTPGroups, r.logger))
		} else {
			r.logger.Info("skipping http_groups: no eligible zones enabled on plan")
		}
	}

	if sc.DNSAnalytics.Enabled {
		eligible := filterZonesByCap(zones, caps, func(c *cloudflare.ZoneCapabilities) bool {
			return c.DNSAnalyticsAdaptiveGroups.Enabled
		})
		if len(eligible) > 0 {
			active = append(active, sources.NewDNSAnalyticsSource(r.client, metricStore, eligible, sc.DNSAnalytics, r.logger))
		} else {
			r.logger.Info("skipping dns_analytics: no eligible zones enabled on plan")
		}
	}

	if sc.HTTP1m.Enabled {
		eligible := filterZonesByCap(zones, caps, func(c *cloudflare.ZoneCapabilities) bool {
			return c.HTTPRequests1mGroups.Enabled
		})
		if len(eligible) > 0 {
			active = append(active, sources.NewHTTP1mSource(r.client, metricStore, eligible, sc.HTTP1m, caps, r.logger))
		} else {
			r.logger.Info("skipping http_1m: dataset disabled on zone plan (requires Pro+)")
		}
	}

	accountID := r.cfg.Cloudflare.AccountID
	if sc.AccessRequests.Enabled {
		if accountID == "" {
			r.logger.Warn("skipping access_requests: cloudflare.account_id is not configured")
		} else {
			active = append(active, sources.NewAccessRequestsSource(r.client, r.store, accountID, sc.AccessRequests, r.logger))
		}
	}
	if sc.AuditLogs.Enabled {
		if accountID == "" {
			r.logger.Warn("skipping audit_logs: cloudflare.account_id is not configured")
		} else {
			active = append(active, sources.NewAuditLogsSource(r.client, r.store, accountID, sc.AuditLogs, r.logger))
		}
	}
	if sc.TunnelStatus.Enabled {
		if accountID == "" {
			r.logger.Warn("skipping tunnel_status: cloudflare.account_id is not configured")
		} else {
			active = append(active, sources.NewTunnelStatusSource(r.client, accountID, sc.TunnelStatus, r.logger))
		}
	}

	for _, src := range active {
		if cs, ok := src.(interface {
			SetCapabilities(map[string]*cloudflare.ZoneCapabilities)
		}); ok {
			cs.SetCapabilities(caps)
		}
		if ls, ok := src.(interface{ SetLossObserver(sources.LossObserver) }); ok {
			ls.SetLossObserver(r.recordLossEvent)
		}
	}

	return active
}

func filterZonesByCap(
	zones []config.ZoneConfig,
	caps map[string]*cloudflare.ZoneCapabilities,
	check func(*cloudflare.ZoneCapabilities) bool,
) []config.ZoneConfig {
	out := make([]config.ZoneConfig, 0, len(zones))
	for _, z := range zones {
		c, ok := caps[z.ID]
		if !ok || c == nil || check(c) {
			out = append(out, z)
		}
	}
	return out
}

func deterministicStagger(source string, interval time.Duration) time.Duration {
	if interval <= 0 {
		return 0
	}
	capDur := interval / 4
	if capDur > maxStartupStagger {
		capDur = maxStartupStagger
	}
	if capDur < time.Millisecond {
		return 0
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(source))
	return time.Duration(uint64(h.Sum32()) % uint64(capDur))
}

func computeFetchTimeout(interval time.Duration) time.Duration {
	if interval <= 0 {
		interval = time.Minute
	}
	minFloor := 20 * time.Second
	if interval < minFloor {
		minFloor = interval
	}
	budget := interval * 60 / 100
	if budget < minFloor {
		budget = minFloor
	}
	if budget > maxFetchTimeout {
		budget = maxFetchTimeout
	}
	return budget
}

func nextPollWait(interval time.Duration, consecutiveFailures int, backoffErr error) time.Duration {
	if interval <= 0 {
		interval = time.Minute
	}
	if backoffErr == nil || consecutiveFailures <= 0 {
		return interval
	}
	var rlErr *httpclient.RateLimitError
	if errors.As(backoffErr, &rlErr) && rlErr.RetryAfter > 0 {
		if rlErr.RetryAfter > interval {
			return rlErr.RetryAfter
		}
		return interval
	}

	shift := consecutiveFailures - 1
	if shift > 6 {
		shift = 6
	}
	wait := interval * time.Duration(1<<shift)

	if cloudflare.IsAuthOrPlanError(backoffErr) {
		if wait > maxAuthBackoff {
			wait = maxAuthBackoff
		}
		if wait < interval {
			wait = interval
		}
		return wait
	}

	capDur := 4 * interval
	if capDur > maxTransientBackoff {
		capDur = maxTransientBackoff
	}
	if capDur < interval {
		capDur = interval
	}
	if wait > capDur {
		wait = capDur
	}
	return wait
}

func (r *Runner) runSource(ctx context.Context, src sources.Source) {
	interval := src.Interval()
	if interval <= 0 {
		interval = time.Minute
	}
	var stagger time.Duration
	if r.jitterFn != nil {
		stagger = r.jitterFn(src.Name(), interval)
	}
	r.logger.Info("scheduling source", "source", src.Name(), "interval", interval.String(), "stagger", stagger.Round(time.Millisecond).String())

	if stagger > 0 {
		t := time.NewTimer(stagger)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}

	consecutiveFailures := 0
	for {
		if ctx.Err() != nil {
			return
		}
		outcome := r.pollOnce(ctx, src)
		if outcome.totalDuration > interval {
			r.recordLossEvent(src.Name(), "poll_overrun", 1)
		}
		if outcome.backoffErr == nil {
			consecutiveFailures = 0
		} else {
			consecutiveFailures++
		}
		wait := nextPollWait(interval, consecutiveFailures, outcome.backoffErr)

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

type pollOutcome struct {
	totalDuration time.Duration
	backoffErr    error
	errClass      health.ErrorClass
}

func (r *Runner) pollOnce(ctx context.Context, src sources.Source) pollOutcome {
	if ctx.Err() != nil {
		return pollOutcome{}
	}

	pollID := fmt.Sprintf("%s-%d", src.Name(), r.pollSeq.Add(1))
	pollLog := r.logger.With("poll_id", pollID, "source", src.Name())
	start := time.Now()

	// Phase 1: Bounded fetch context.
	fetchCtx, fetchCancel := context.WithTimeout(ctx, computeFetchTimeout(src.Interval()))
	events, metrics, pollErr := src.Poll(fetchCtx)
	fetchCancel()
	fetchDur := time.Since(start)

	if len(events) > 0 {
		r.eventsIngested.Add(int64(len(events)))
	}

	if pollErr != nil {
		attrs := []any{
			"events_fetched", len(events),
			"metrics_fetched", len(metrics),
			"duration_ms", fetchDur.Milliseconds(),
			"status", "error",
			"error", pollErr,
		}
		if cloudflare.IsAuthOrPlanError(pollErr) {
			if hint := cloudflare.RequiredPermissionHint(src.Name()); hint != "" {
				attrs = append(attrs, "permission_hint", hint)
			}
		}
		pollLog.Warn("source fetch failed", attrs...)
	} else if len(events) > 0 {
		pollLog.Info("source fetch succeeded",
			"events_fetched", len(events),
			"metrics_fetched", len(metrics),
			"duration_ms", fetchDur.Milliseconds(),
			"status", "ok",
		)
	} else if len(metrics) > 0 {
		pollLog.Debug("source fetch succeeded",
			"events_fetched", 0,
			"metrics_fetched", len(metrics),
			"duration_ms", fetchDur.Milliseconds(),
			"status", "ok",
		)
	} else {
		pollLog.Debug("source fetch returned no data",
			"events_fetched", 0,
			"metrics_fetched", 0,
			"duration_ms", fetchDur.Milliseconds(),
			"status", "ok",
		)
	}

	// Phase 2: Bounded delivery context derived from parent shutdown ctx (45s).
	var (
		logRes    sinks.DispatchResult
		metricRes sinks.DispatchResult
	)
	if r.fanout != nil {
		deliverTimeout := r.deliveryTimeout
		if deliverTimeout <= 0 {
			deliverTimeout = defaultDeliveryTimeout
		}
		deliverCtx, deliverCancel := context.WithTimeout(ctx, deliverTimeout)
		deliverCtx = context.WithValue(deliverCtx, pollIDContextKey{}, pollID)

		if len(events) > 0 {
			logRes = r.fanout.WriteLogs(deliverCtx, events)
		}
		_, isCommitter := src.(sources.Committer)
		if !(isCommitter && logRes.RequiredErr != nil && hasCounterMetrics(metrics)) {
			if pollErr == nil {
				metricRes = r.fanout.WriteSourceMetrics(deliverCtx, src.Name(), metrics)
			} else if len(metrics) > 0 {
				metricRes = r.fanout.WriteMetrics(deliverCtx, metrics)
			}
		}
		deliverCancel()
	}

	requiredSinkErr := errors.Join(logRes.RequiredErr, metricRes.RequiredErr)

	// Phase 3: Uncancelled commit context (5s) so commits survive shutdown cancellation after delivery.
	var commitErr error
	if c, ok := src.(sources.Committer); ok {
		if requiredSinkErr == nil {
			commitTimeout := r.commitTimeout
			if commitTimeout <= 0 {
				commitTimeout = defaultCommitTimeout
			}
			commitCtx, commitCancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
			commitErr = c.Commit(commitCtx)
			commitCancel()
			r.recordCheckpointOp("set", commitErr)
			if commitErr != nil {
				pollLog.Warn("failed to commit source state", "error", commitErr)
			}
		} else {
			if metricRes.LocalApplied && len(metrics) > 0 {
				if hc, ok := src.(sources.MetricHostCommitter); ok {
					hc.CommitHosts()
				}
			}
			c.Discard()
		}
	}

	errClass := classifyPollError(pollErr, requiredSinkErr, commitErr)
	cycleOK := pollErr == nil && requiredSinkErr == nil && commitErr == nil

	r.health.RecordPoll(src.Name(), errClass)

	r.prevErrMu.Lock()
	wasUnhealthy := r.prevUnhealthy[src.Name()]
	r.prevUnhealthy[src.Name()] = !cycleOK
	r.prevErrMu.Unlock()
	if cycleOK && wasUnhealthy {
		pollLog.Info("source recovered", "events_fetched", len(events), "metrics_fetched", len(metrics))
	}

	totalDur := time.Since(start)
	if r.metrics != nil {
		r.metrics.RecordSourcePoll(src.Name(), len(events), totalDur, pollErr, cycleOK)
	}

	var backoffErr error
	if pollErr != nil {
		backoffErr = pollErr
	} else if requiredSinkErr != nil {
		backoffErr = requiredSinkErr
	} else if commitErr != nil {
		backoffErr = commitErr
	}

	return pollOutcome{
		totalDuration: totalDur,
		backoffErr:    backoffErr,
		errClass:      errClass,
	}
}

func classifyPollError(pollErr, requiredSinkErr, commitErr error) health.ErrorClass {
	if pollErr != nil {
		var rlErr *httpclient.RateLimitError
		if errors.As(pollErr, &rlErr) {
			return health.ErrorRateLimited
		}
		if cloudflare.IsAuthOrPlanError(pollErr) {
			return health.ErrorAuth
		}
		return health.ErrorPoll
	}
	if requiredSinkErr != nil {
		return health.ErrorSink
	}
	if commitErr != nil {
		return health.ErrorCheckpoint
	}
	return health.ErrorNone
}

func hasCounterMetrics(samples []model.MetricSample) bool {
	for _, s := range samples {
		if s.Type == model.MetricCounter {
			return true
		}
	}
	return false
}
