package sources

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

const dnsAnalyticsRowLimit = 1000

const dnsAnalyticsQuery = `query ($zoneTag: String!, $since: Time!, $until: Time!) {
	viewer {
		zones(filter: { zoneTag: $zoneTag }) {
			dnsAnalyticsAdaptiveGroups(
				filter: { datetime_geq: $since, datetime_lt: $until }
				limit: 1000
			) {
				count
				dimensions {
					queryType
					responseCode
				}
			}
		}
	}
}`

type dnsAnalyticsResponse struct {
	Viewer struct {
		Zones []struct {
			DNSAnalyticsAdaptiveGroups []struct {
				Count      uint64 `json:"count"`
				Dimensions struct {
					QueryType    string `json:"queryType"`
					ResponseCode string `json:"responseCode"`
				} `json:"dimensions"`
			} `json:"dnsAnalyticsAdaptiveGroups"`
		} `json:"zones"`
	} `json:"viewer"`
}

// DNSAnalyticsSource polls GraphQL dnsAnalyticsAdaptiveGroups over settled windows.
type DNSAnalyticsSource struct {
	client *cloudflare.Client
	store  checkpoint.Store
	zones  []config.ZoneConfig
	cfg    config.WindowSourceConfig
	logger *slog.Logger
	now    func() time.Time

	mu                 sync.Mutex
	caps               map[string]*cloudflare.ZoneCapabilities
	lossObserver       LossObserver
	pendingCheckpoints []pendingCheckpoint
}

func NewDNSAnalyticsSource(
	client *cloudflare.Client,
	store checkpoint.Store,
	zones []config.ZoneConfig,
	cfg config.WindowSourceConfig,
	logger *slog.Logger,
) *DNSAnalyticsSource {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.Lag <= 0 {
		cfg.Lag = 2 * time.Minute
	}
	return &DNSAnalyticsSource{
		client: client,
		store:  store,
		zones:  zones,
		cfg:    cfg,
		logger: logger,
		now:    time.Now,
	}
}

func (s *DNSAnalyticsSource) Name() string            { return "dns_analytics" }
func (s *DNSAnalyticsSource) Interval() time.Duration { return s.cfg.Interval }

// SetCapabilities supplies probed per-zone Cloudflare GraphQL retention/span bounds.
func (s *DNSAnalyticsSource) SetCapabilities(caps map[string]*cloudflare.ZoneCapabilities) {
	s.mu.Lock()
	s.caps = caps
	s.mu.Unlock()
}

// SetLossObserver registers a callback for lossy-boundary metrics.
func (s *DNSAnalyticsSource) SetLossObserver(fn LossObserver) {
	s.mu.Lock()
	s.lossObserver = fn
	s.mu.Unlock()
}

func (s *DNSAnalyticsSource) emitLoss(reason string, n float64) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	obs := s.lossObserver
	s.mu.Unlock()
	if obs != nil {
		obs(s.Name(), reason, n)
	}
}

func (s *DNSAnalyticsSource) zoneBounds(zoneID string) WindowBounds {
	s.mu.Lock()
	c := s.caps[zoneID]
	s.mu.Unlock()
	if c == nil {
		return defaultWindowBounds()
	}
	return windowBoundsFromCap(&c.DNSAnalyticsAdaptiveGroups)
}

type dnsMetricKey struct {
	zone         string
	queryType    string
	responseCode string
}

func (s *DNSAnalyticsSource) Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error) {
	s.mu.Lock()
	s.pendingCheckpoints = nil
	s.mu.Unlock()

	now := s.now().UTC()
	var (
		metrics   []model.MetricSample
		pendingCP []pendingCheckpoint
		errs      []error
	)

	for _, z := range s.zones {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		cpKey := fmt.Sprintf("dns_analytics:%s", z.ID)
		wr, err := settledWindow(ctx, s.store, cpKey, now, s.cfg.Lag, s.cfg.Interval, time.Second, s.zoneBounds(z.ID))
		if err != nil {
			s.logger.Warn("dns_analytics checkpoint lookup failed; deferring zone poll",
				"zone", z.Name, "zone_id", z.ID, "error", err)
			errs = append(errs, fmt.Errorf("dns_analytics checkpoint %s: %w", z.Name, err))
			continue
		}
		if !wr.OK {
			continue
		}
		if wr.Clamped {
			s.logger.Warn("dns_analytics checkpoint older than Cloudflare retention; clamping window forward",
				"zone", z.Name, "zone_id", z.ID, "skipped", wr.Skipped.Round(time.Second).String())
			s.emitLoss("window_clamped", 1)
		}

		vars := map[string]any{
			"zoneTag": z.ID,
			"since":   wr.From.Format(time.RFC3339),
			"until":   wr.To.Format(time.RFC3339),
		}
		var resp dnsAnalyticsResponse
		if err := s.client.GraphQL(ctx, dnsAnalyticsQuery, vars, &resp); err != nil {
			s.logger.Warn("dns_analytics poll failed for zone", "zone", z.Name, "zone_id", z.ID, "error", err)
			errs = append(errs, err)
			continue
		}

		counts := make(map[dnsMetricKey]float64)
		rawRows := 0
		for _, zoneData := range resp.Viewer.Zones {
			for _, row := range zoneData.DNSAnalyticsAdaptiveGroups {
				rawRows++
				if row.Count == 0 {
					continue
				}
				mk := dnsMetricKey{
					zone:         z.Name,
					queryType:    row.Dimensions.QueryType,
					responseCode: row.Dimensions.ResponseCode,
				}
				counts[mk] += float64(row.Count)
			}
		}

		if rawRows >= dnsAnalyticsRowLimit {
			s.logger.Warn("dns_analytics reached query limit; grouped metrics may be truncated",
				"zone", z.Name, "limit", dnsAnalyticsRowLimit, "rows", rawRows)
			s.emitLoss("truncated", 1)
		}

		for mk, v := range counts {
			metrics = append(metrics, model.MetricSample{
				Name: "cloudflare_zone_dns_queries_total",
				Help: "Total Cloudflare authoritative DNS queries.",
				Type: model.MetricCounter,
				Labels: map[string]string{
					"zone":          mk.zone,
					"query_type":    mk.queryType,
					"response_code": mk.responseCode,
				},
				Value:     v,
				Timestamp: wr.To,
			})
		}

		pendingCP = append(pendingCP, pendingCheckpoint{key: cpKey, zone: z.Name, ts: wr.To})
	}

	s.mu.Lock()
	s.pendingCheckpoints = pendingCP
	s.mu.Unlock()

	return nil, metrics, errors.Join(errs...)
}

func (s *DNSAnalyticsSource) Commit(ctx context.Context) error {
	s.mu.Lock()
	cps := s.pendingCheckpoints
	s.pendingCheckpoints = nil
	s.mu.Unlock()

	if len(cps) == 0 {
		return nil
	}
	updates := make(map[string]time.Time, len(cps))
	for _, cp := range cps {
		updates[cp.key] = cp.ts
	}
	if err := checkpoint.SetMany(ctx, s.store, updates); err != nil {
		s.logger.Warn("failed to persist dns_analytics checkpoints", "count", len(updates), "error", err)
		return fmt.Errorf("dns_analytics checkpoints: %w", err)
	}
	return nil
}

func (s *DNSAnalyticsSource) Discard() {
	s.mu.Lock()
	s.pendingCheckpoints = nil
	s.mu.Unlock()
}
