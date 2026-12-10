package sources

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

type httpGroupRow struct {
	Count      uint64 `json:"count"`
	Dimensions struct {
		ClientRequestHTTPHost string `json:"clientRequestHTTPHost"`
		ClientCountryName     string `json:"clientCountryName"`
		EdgeResponseStatus    int    `json:"edgeResponseStatus"`
		OriginResponseStatus  int    `json:"originResponseStatus"`
		SecurityAction        string `json:"securityAction"`
	} `json:"dimensions"`
}

type httpGroupsResponse struct {
	Viewer struct {
		Zones []struct {
			HTTPRequestsAdaptiveGroups []httpGroupRow `json:"httpRequestsAdaptiveGroups"`
		} `json:"zones"`
	} `json:"viewer"`
}

// HTTPGroupsSource polls Cloudflare GraphQL httpRequestsAdaptiveGroups (Free+)
// over settled non-overlapping windows [watermark, now - lag) and emits counter deltas.
type HTTPGroupsSource struct {
	client          *cloudflare.Client
	store           checkpoint.Store
	zones           []config.ZoneConfig
	cfg             config.HTTPGroupsSourceConfig
	dimensions      []string
	hasOriginStatus bool
	logger          *slog.Logger
	now             func() time.Time
	hostLimiter     *hostLimiter

	mu                 sync.Mutex
	caps               map[string]*cloudflare.ZoneCapabilities
	lossObserver       LossObserver
	pendingCheckpoints []pendingCheckpoint
}

func NewHTTPGroupsSource(
	client *cloudflare.Client,
	store checkpoint.Store,
	zones []config.ZoneConfig,
	cfg config.HTTPGroupsSourceConfig,
	logger *slog.Logger,
) *HTTPGroupsSource {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.Limit <= 0 {
		cfg.Limit = 1000
	}
	if cfg.Lag <= 0 {
		cfg.Lag = 2 * time.Minute
	}
	if cfg.MaxHosts <= 0 {
		cfg.MaxHosts = config.DefaultMaxHosts
	}
	dims := sanitizeDimensions(cfg.Dimensions)
	if len(dims) == 0 {
		dims = append([]string(nil), config.DefaultHTTPDimensions...)
	}
	hasOrigin := false
	for _, d := range dims {
		if d == "originResponseStatus" {
			hasOrigin = true
			break
		}
	}
	return &HTTPGroupsSource{
		client:          client,
		store:           store,
		zones:           zones,
		cfg:             cfg,
		dimensions:      dims,
		hasOriginStatus: hasOrigin,
		logger:          logger,
		now:             time.Now,
		hostLimiter:     newHostLimiter(cfg.MaxHosts, cfg.AllowHosts, logger),
	}
}

func sanitizeDimensions(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.TrimSpace(d)
		if config.AllowedHTTPDimensions[d] && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func (s *HTTPGroupsSource) Name() string            { return "http_groups" }
func (s *HTTPGroupsSource) Interval() time.Duration { return s.cfg.Interval }

// SetCapabilities supplies probed per-zone Cloudflare GraphQL retention/span bounds.
func (s *HTTPGroupsSource) SetCapabilities(caps map[string]*cloudflare.ZoneCapabilities) {
	s.mu.Lock()
	s.caps = caps
	s.mu.Unlock()
}

// SetLossObserver registers a callback for lossy-boundary metrics.
func (s *HTTPGroupsSource) SetLossObserver(fn LossObserver) {
	s.mu.Lock()
	s.lossObserver = fn
	s.mu.Unlock()
}

func (s *HTTPGroupsSource) emitLoss(reason string, n float64) {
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

func (s *HTTPGroupsSource) zoneBounds(zoneID string) WindowBounds {
	s.mu.Lock()
	c := s.caps[zoneID]
	s.mu.Unlock()
	if c == nil {
		return defaultWindowBounds()
	}
	return windowBoundsFromCap(&c.HTTPRequestsAdaptiveGroups)
}

type httpMetricKey struct {
	zone           string
	host           string
	country        string
	edgeStatus     string
	reachedOrigin  string
	securityAction string
}

func (s *HTTPGroupsSource) buildQuery() string {
	return fmt.Sprintf(`query ($zoneTag: String!, $since: Time!, $until: Time!, $limit: Int!) {
	viewer {
		zones(filter: { zoneTag: $zoneTag }) {
			httpRequestsAdaptiveGroups(
				filter: { datetime_geq: $since, datetime_lt: $until }
				limit: $limit
			) {
				count
				dimensions {
					%s
				}
			}
		}
	}
}`, strings.Join(s.dimensions, "\n\t\t\t\t\t"))
}

type zoneHTTPResult struct {
	to        time.Time
	rawCounts map[httpMetricKey]float64
}

func (s *HTTPGroupsSource) Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error) {
	s.mu.Lock()
	s.pendingCheckpoints = nil
	s.mu.Unlock()
	s.hostLimiter.Discard()

	now := s.now().UTC()
	query := s.buildQuery()
	var (
		metrics        []model.MetricSample
		zoneResults    []zoneHTTPResult
		pollHostCounts = make(map[string]float64)
		pendingCP      []pendingCheckpoint
		errs           []error
	)

	for _, z := range s.zones {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		cpKey := fmt.Sprintf("http_groups:%s", z.ID)
		wr, err := settledWindow(ctx, s.store, cpKey, now, s.cfg.Lag, s.cfg.Interval, time.Second, s.zoneBounds(z.ID))
		if err != nil {
			s.logger.Warn("http_groups checkpoint lookup failed; deferring zone poll",
				"zone", z.Name, "zone_id", z.ID, "error", err)
			errs = append(errs, fmt.Errorf("http_groups checkpoint %s: %w", z.Name, err))
			continue
		}
		if !wr.OK {
			continue
		}
		if wr.Clamped {
			s.logger.Warn("http_groups checkpoint older than Cloudflare retention; clamping window forward",
				"zone", z.Name, "zone_id", z.ID, "skipped", wr.Skipped.Round(time.Second).String())
			s.emitLoss("window_clamped", 1)
		}

		vars := map[string]any{
			"zoneTag": z.ID,
			"since":   wr.From.Format(time.RFC3339),
			"until":   wr.To.Format(time.RFC3339),
			"limit":   s.cfg.Limit,
		}
		var resp httpGroupsResponse
		if err := s.client.GraphQL(ctx, query, vars, &resp); err != nil {
			s.logger.Warn("http_groups poll failed for zone", "zone", z.Name, "zone_id", z.ID, "error", err)
			errs = append(errs, err)
			continue
		}

		rawCounts := make(map[httpMetricKey]float64)
		rawRows := 0
		for _, zoneData := range resp.Viewer.Zones {
			for _, row := range zoneData.HTTPRequestsAdaptiveGroups {
				rawRows++
				if row.Count == 0 {
					continue
				}
				edgeStatus := ""
				if row.Dimensions.EdgeResponseStatus > 0 {
					edgeStatus = strconv.Itoa(row.Dimensions.EdgeResponseStatus)
				}
				reachedOrigin := "unknown"
				if s.hasOriginStatus {
					reachedOrigin = boolLabel(row.Dimensions.OriginResponseStatus > 0)
				}
				canonHost := model.CanonicalizeHTTPHost(row.Dimensions.ClientRequestHTTPHost)
				mk := httpMetricKey{
					zone:           z.Name,
					host:           canonHost,
					country:        row.Dimensions.ClientCountryName,
					edgeStatus:     edgeStatus,
					reachedOrigin:  reachedOrigin,
					securityAction: row.Dimensions.SecurityAction,
				}
				rawCounts[mk] += float64(row.Count)
				if canonHost != "" {
					pollHostCounts[canonHost] += float64(row.Count)
				}
			}
		}

		if rawRows >= s.cfg.Limit {
			s.logger.Warn("http_groups reached query limit; grouped metrics in this window may be truncated",
				"zone", z.Name, "limit", s.cfg.Limit, "rows", rawRows)
			s.emitLoss("truncated", 1)
		}

		if len(rawCounts) > 0 {
			zoneResults = append(zoneResults, zoneHTTPResult{to: wr.To, rawCounts: rawCounts})
		}
		pendingCP = append(pendingCP, pendingCheckpoint{key: cpKey, zone: z.Name, ts: wr.To})
	}

	if len(zoneResults) > 0 {
		hostMap := s.hostLimiter.StageResolve(pollHostCounts)
		for _, zr := range zoneResults {
			counts := make(map[httpMetricKey]float64, len(zr.rawCounts))
			for mk, v := range zr.rawCounts {
				if mk.host != "" {
					mk.host = hostMap[mk.host]
				}
				counts[mk] += v
			}
			for mk, v := range counts {
				metrics = append(metrics, model.MetricSample{
					Name: "cloudflare_zone_requests_total",
					Help: `Total Cloudflare edge HTTP requests (reached_origin="false" reflects originResponseStatus == 0, including edge cache hits and blocks).`,
					Type: model.MetricCounter,
					Labels: map[string]string{
						"zone":            mk.zone,
						"http_host":       mk.host,
						"country":         mk.country,
						"edge_status":     mk.edgeStatus,
						"reached_origin":  mk.reachedOrigin,
						"security_action": mk.securityAction,
					},
					Value:     v,
					Timestamp: zr.to,
				})
			}
		}
	}

	s.mu.Lock()
	s.pendingCheckpoints = pendingCP
	s.mu.Unlock()

	return nil, metrics, errors.Join(errs...)
}

func (s *HTTPGroupsSource) Commit(ctx context.Context) error {
	s.mu.Lock()
	cps := s.pendingCheckpoints
	s.pendingCheckpoints = nil
	s.mu.Unlock()

	if overflow := s.hostLimiter.Commit(); overflow > 0 {
		s.emitLoss("host_overflow", overflow)
	}

	if len(cps) == 0 {
		return nil
	}
	updates := make(map[string]time.Time, len(cps))
	for _, cp := range cps {
		updates[cp.key] = cp.ts
	}
	if err := checkpoint.SetMany(ctx, s.store, updates); err != nil {
		s.logger.Warn("failed to persist http_groups checkpoints", "count", len(updates), "error", err)
		return fmt.Errorf("http_groups checkpoints: %w", err)
	}
	return nil
}

func (s *HTTPGroupsSource) CommitHosts() {
	if overflow := s.hostLimiter.Commit(); overflow > 0 {
		s.emitLoss("host_overflow", overflow)
	}
}

func (s *HTTPGroupsSource) Discard() {
	s.mu.Lock()
	s.pendingCheckpoints = nil
	s.mu.Unlock()
	s.hostLimiter.Discard()
}
