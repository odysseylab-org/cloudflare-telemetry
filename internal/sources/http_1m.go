package sources

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

const http1mQuery = `query ($zoneTag: String!, $since: Time!, $until: Time!) {
	viewer {
		zones(filter: { zoneTag: $zoneTag }) {
			httpRequests1mGroups(
				filter: { datetimeMinute_geq: $since, datetimeMinute_lt: $until }
				limit: 1000
			) {
				sum {
					responseStatusMap {
						edgeResponseStatus
						requests
					}
				}
			}
		}
	}
}`

type http1mResponse struct {
	Viewer struct {
		Zones []struct {
			HTTPRequests1mGroups []struct {
				Sum struct {
					ResponseStatusMap []struct {
						EdgeResponseStatus int    `json:"edgeResponseStatus"`
						Requests           uint64 `json:"requests"`
					} `json:"responseStatusMap"`
				} `json:"sum"`
			} `json:"httpRequests1mGroups"`
		} `json:"zones"`
	} `json:"viewer"`
}

// HTTP1mSource polls GraphQL httpRequests1mGroups (Pro+ plans), auto-gated per zone
// using Cloudflare's GraphQL zone capabilities probe.
type HTTP1mSource struct {
	client *cloudflare.Client
	store  checkpoint.Store
	zones  []config.ZoneConfig
	cfg    config.WindowSourceConfig
	logger *slog.Logger
	now    func() time.Time

	mu                 sync.Mutex
	enabled            map[string]bool
	probed             map[string]bool
	pendingCheckpoints []pendingCheckpoint
}

// NewHTTP1mSource creates an HTTP1mSource. If caps is provided, pre-probed zone capabilities
// are used; otherwise each zone is probed lazily on first Poll.
func NewHTTP1mSource(
	client *cloudflare.Client,
	store checkpoint.Store,
	zones []config.ZoneConfig,
	cfg config.WindowSourceConfig,
	caps map[string]*cloudflare.ZoneCapabilities,
	logger *slog.Logger,
) *HTTP1mSource {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.Lag <= 0 {
		cfg.Lag = 2 * time.Minute
	}
	enabled := make(map[string]bool, len(caps))
	probed := make(map[string]bool, len(caps))
	for zoneID, c := range caps {
		if c != nil {
			probed[zoneID] = true
			enabled[zoneID] = c.HTTPRequests1mGroups.Enabled
		}
	}
	return &HTTP1mSource{
		client:  client,
		store:   store,
		zones:   zones,
		cfg:     cfg,
		logger:  logger,
		now:     time.Now,
		enabled: enabled,
		probed:  probed,
	}
}

func (s *HTTP1mSource) Name() string            { return "http_1m" }
func (s *HTTP1mSource) Interval() time.Duration { return s.cfg.Interval }

func (s *HTTP1mSource) isZoneEnabled(ctx context.Context, z config.ZoneConfig) bool {
	s.mu.Lock()
	if s.probed[z.ID] {
		ok := s.enabled[z.ID]
		s.mu.Unlock()
		return ok
	}
	s.mu.Unlock()

	caps, err := s.client.ProbeZoneCapabilities(ctx, z.ID)
	if err != nil {
		s.logger.Warn("http_1m capability probe failed; skipping zone", "zone", z.Name, "zone_id", z.ID, "error", err)
		return false
	}

	s.mu.Lock()
	s.probed[z.ID] = true
	s.enabled[z.ID] = caps.HTTPRequests1mGroups.Enabled
	s.mu.Unlock()

	if !caps.HTTPRequests1mGroups.Enabled {
		s.logger.Info("http_1m disabled for zone (requires Pro+ plan)", "zone", z.Name, "zone_id", z.ID)
	}
	return caps.HTTPRequests1mGroups.Enabled
}

type http1mMetricKey struct {
	zone   string
	status string
}

func (s *HTTP1mSource) Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error) {
	s.mu.Lock()
	s.pendingCheckpoints = nil
	s.mu.Unlock()

	now := s.now().UTC()
	var (
		metrics   []model.MetricSample
		pendingCP []pendingCheckpoint
		firstErr  error
	)

	for _, z := range s.zones {
		if !s.isZoneEnabled(ctx, z) {
			continue
		}

		cpKey := fmt.Sprintf("http_1m:%s", z.ID)
		from, to, ok := settledWindow(ctx, s.store, cpKey, now, s.cfg.Lag, s.cfg.Interval, time.Minute)
		if !ok {
			continue
		}

		vars := map[string]any{
			"zoneTag": z.ID,
			"since":   from.Format(time.RFC3339),
			"until":   to.Format(time.RFC3339),
		}
		var resp http1mResponse
		if err := s.client.GraphQL(ctx, http1mQuery, vars, &resp); err != nil {
			s.logger.Warn("http_1m poll failed for zone", "zone", z.Name, "zone_id", z.ID, "error", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		counts := make(map[http1mMetricKey]float64)
		for _, zoneData := range resp.Viewer.Zones {
			for _, group := range zoneData.HTTPRequests1mGroups {
				for _, entry := range group.Sum.ResponseStatusMap {
					if entry.Requests == 0 {
						continue
					}
					mk := http1mMetricKey{
						zone:   z.Name,
						status: strconv.Itoa(entry.EdgeResponseStatus),
					}
					counts[mk] += float64(entry.Requests)
				}
			}
		}

		for mk, v := range counts {
			metrics = append(metrics, model.MetricSample{
				Name: "cloudflare_zone_requests_1m_total",
				Help: "Total Cloudflare 1-minute rollup HTTP requests (Pro+ plans).",
				Type: model.MetricCounter,
				Labels: map[string]string{
					"zone":   mk.zone,
					"status": mk.status,
				},
				Value:     v,
				Timestamp: to,
			})
		}

		pendingCP = append(pendingCP, pendingCheckpoint{key: cpKey, zone: z.Name, ts: to})
	}

	s.mu.Lock()
	s.pendingCheckpoints = pendingCP
	s.mu.Unlock()

	return nil, metrics, firstErr
}

func (s *HTTP1mSource) Commit(ctx context.Context) error {
	s.mu.Lock()
	cps := s.pendingCheckpoints
	s.pendingCheckpoints = nil
	s.mu.Unlock()

	var errs []error
	for _, cp := range cps {
		if err := s.store.Set(ctx, cp.key, cp.ts); err != nil {
			s.logger.Warn("failed to persist http_1m checkpoint", "zone", cp.zone, "error", err)
			errs = append(errs, fmt.Errorf("http_1m checkpoint %s: %w", cp.zone, err))
		}
	}
	return errors.Join(errs...)
}

func (s *HTTP1mSource) Discard() {
	s.mu.Lock()
	s.pendingCheckpoints = nil
	s.mu.Unlock()
}
