package runner

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/sinks"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/sources"
)

// Runner coordinates zone discovery, capability probing, periodic source polling,
// and fanout dispatch to configured log and metric sinks.
type Runner struct {
	cfg    *config.Config
	client *cloudflare.Client
	store  checkpoint.Store
	fanout *sinks.Fanout
	prom   *sinks.PrometheusSink
	logger *slog.Logger
}

// New constructs a Runner. prom may be nil if the Prometheus sink is disabled.
func New(
	cfg *config.Config,
	client *cloudflare.Client,
	store checkpoint.Store,
	fanout *sinks.Fanout,
	prom *sinks.PrometheusSink,
	logger *slog.Logger,
) *Runner {
	if logger == nil {
		logger = slog.Default()
	}
	return &Runner{
		cfg:    cfg,
		client: client,
		store:  store,
		fanout: fanout,
		prom:   prom,
		logger: logger,
	}
}

// Run resolves zones, probes capabilities, starts all enabled sources, and blocks until
// ctx is canceled and all polling goroutines exit cleanly.
func (r *Runner) Run(ctx context.Context) error {
	zones, err := r.resolveZones(ctx)
	if err != nil {
		r.logger.Warn("zone discovery failed; zone-scoped sources will be skipped", "error", err)
	}

	caps := r.probeCapabilities(ctx, zones)
	activeSources := r.buildSources(zones, caps)

	if len(activeSources) == 0 {
		r.logger.Warn("no active sources scheduled; waiting for shutdown signal")
		<-ctx.Done()
		return nil
	}

	r.logger.Info("starting cloudflare-telemetry runner",
		"zones", len(zones),
		"sources", len(activeSources),
	)

	var wg sync.WaitGroup
	for _, src := range activeSources {
		wg.Add(1)
		go func(s sources.Source) {
			defer wg.Done()
			r.runSource(ctx, s)
		}(src)
	}

	<-ctx.Done()
	r.logger.Info("shutting down runner")
	wg.Wait()
	return nil
}

func (r *Runner) resolveZones(ctx context.Context) ([]config.ZoneConfig, error) {
	if len(r.cfg.Cloudflare.Zones) > 0 {
		return r.cfg.Cloudflare.Zones, nil
	}
	discovered, err := r.client.DiscoverZones(ctx)
	if err != nil {
		return nil, err
	}
	zones := make([]config.ZoneConfig, 0, len(discovered))
	for _, z := range discovered {
		zones = append(zones, config.ZoneConfig{ID: z.ID, Name: z.Name})
		r.logger.Info("discovered cloudflare zone", "zone", z.Name, "zone_id", z.ID, "plan", z.Plan.Name)
	}
	return zones, nil
}

func (r *Runner) probeCapabilities(ctx context.Context, zones []config.ZoneConfig) map[string]*cloudflare.ZoneCapabilities {
	caps := make(map[string]*cloudflare.ZoneCapabilities, len(zones))
	for _, z := range zones {
		c, err := r.client.ProbeZoneCapabilities(ctx, z.ID)
		if err != nil {
			r.logger.Warn("zone capabilities probe failed; assuming configured datasets are enabled",
				"zone", z.Name, "zone_id", z.ID, "error", err)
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
	return caps
}

func (r *Runner) buildSources(zones []config.ZoneConfig, caps map[string]*cloudflare.ZoneCapabilities) []sources.Source {
	sc := r.cfg.Sources
	var active []sources.Source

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
			active = append(active, sources.NewHTTPGroupsSource(r.client, r.store, eligible, sc.HTTPGroups, r.logger))
		} else {
			r.logger.Info("skipping http_groups: no eligible zones enabled on plan")
		}
	}

	if sc.DNSAnalytics.Enabled {
		eligible := filterZonesByCap(zones, caps, func(c *cloudflare.ZoneCapabilities) bool {
			return c.DNSAnalyticsAdaptiveGroups.Enabled
		})
		if len(eligible) > 0 {
			active = append(active, sources.NewDNSAnalyticsSource(r.client, r.store, eligible, sc.DNSAnalytics, r.logger))
		} else {
			r.logger.Info("skipping dns_analytics: no eligible zones enabled on plan")
		}
	}

	if sc.HTTP1m.Enabled {
		eligible := filterZonesByCap(zones, caps, func(c *cloudflare.ZoneCapabilities) bool {
			return c.HTTPRequests1mGroups.Enabled
		})
		if len(eligible) > 0 {
			active = append(active, sources.NewHTTP1mSource(r.client, r.store, eligible, sc.HTTP1m, caps, r.logger))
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

func (r *Runner) runSource(ctx context.Context, src sources.Source) {
	interval := src.Interval()
	if interval <= 0 {
		interval = time.Minute
	}
	r.logger.Info("scheduling source", "source", src.Name(), "interval", interval.String())

	r.pollOnce(ctx, src)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.pollOnce(ctx, src)
		}
	}
}

func (r *Runner) pollOnce(ctx context.Context, src sources.Source) {
	if ctx.Err() != nil {
		return
	}
	start := time.Now()
	events, metrics, pollErr := src.Poll(ctx)

	var sinkErrs []error
	if len(events) > 0 {
		if err := r.fanout.WriteLogs(ctx, events); err != nil {
			sinkErrs = append(sinkErrs, err)
		}
	}
	if len(metrics) > 0 {
		if err := r.fanout.WriteMetrics(ctx, metrics); err != nil {
			sinkErrs = append(sinkErrs, err)
		}
	}

	totalErr := errors.Join(append([]error{pollErr}, sinkErrs...)...)
	if r.prom != nil {
		r.prom.RecordPollResult(src.Name(), totalErr)
	}

	duration := time.Since(start).Round(time.Millisecond)
	if totalErr != nil {
		r.logger.Warn("source poll completed with error",
			"source", src.Name(),
			"events", len(events),
			"metrics", len(metrics),
			"duration", duration.String(),
			"error", totalErr,
		)
		return
	}
	r.logger.Debug("source poll succeeded",
		"source", src.Name(),
		"events", len(events),
		"metrics", len(metrics),
		"duration", duration.String(),
	)
}
