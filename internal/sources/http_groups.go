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

var allowedHTTPDimensions = map[string]bool{
	"clientRequestHTTPHost": true,
	"clientCountryName":     true,
	"edgeResponseStatus":    true,
	"originResponseStatus":  true,
	"securityAction":        true,
	"cacheStatus":           true,
	"clientRequestHTTPMethodName": true,
	"clientRequestHTTPProtocol":   true,
	"edgeResponseContentTypeName": true,
}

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
	client      *cloudflare.Client
	store       checkpoint.Store
	zones       []config.ZoneConfig
	cfg         config.HTTPGroupsSourceConfig
	dimensions  []string
	logger      *slog.Logger
	now         func() time.Time
	hostLimiter *hostLimiter

	mu                 sync.Mutex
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
	return &HTTPGroupsSource{
		client:      client,
		store:       store,
		zones:       zones,
		cfg:         cfg,
		dimensions:  dims,
		logger:      logger,
		now:         time.Now,
		hostLimiter: newHostLimiter(cfg.MaxHosts),
	}
}

func sanitizeDimensions(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.TrimSpace(d)
		if allowedHTTPDimensions[d] && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func (s *HTTPGroupsSource) Name() string            { return "http_groups" }
func (s *HTTPGroupsSource) Interval() time.Duration { return s.cfg.Interval }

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
		firstErr       error
	)

	for _, z := range s.zones {
		cpKey := fmt.Sprintf("http_groups:%s", z.ID)
		from, to, ok := settledWindow(ctx, s.store, cpKey, now, s.cfg.Lag, s.cfg.Interval, time.Second)
		if !ok {
			continue
		}

		vars := map[string]any{
			"zoneTag": z.ID,
			"since":   from.Format(time.RFC3339),
			"until":   to.Format(time.RFC3339),
			"limit":   s.cfg.Limit,
		}
		var resp httpGroupsResponse
		if err := s.client.GraphQL(ctx, query, vars, &resp); err != nil {
			s.logger.Warn("http_groups poll failed for zone", "zone", z.Name, "zone_id", z.ID, "error", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		rawCounts := make(map[httpMetricKey]float64)
		for _, zoneData := range resp.Viewer.Zones {
			for _, row := range zoneData.HTTPRequestsAdaptiveGroups {
				if row.Count == 0 {
					continue
				}
				edgeStatus := ""
				if row.Dimensions.EdgeResponseStatus > 0 {
					edgeStatus = strconv.Itoa(row.Dimensions.EdgeResponseStatus)
				}
				mk := httpMetricKey{
					zone:           z.Name,
					host:           row.Dimensions.ClientRequestHTTPHost,
					country:        row.Dimensions.ClientCountryName,
					edgeStatus:     edgeStatus,
					reachedOrigin:  boolLabel(row.Dimensions.OriginResponseStatus > 0),
					securityAction: row.Dimensions.SecurityAction,
				}
				rawCounts[mk] += float64(row.Count)
				pollHostCounts[row.Dimensions.ClientRequestHTTPHost] += float64(row.Count)
			}
		}

		if len(rawCounts) > 0 {
			zoneResults = append(zoneResults, zoneHTTPResult{to: to, rawCounts: rawCounts})
		}
		pendingCP = append(pendingCP, pendingCheckpoint{key: cpKey, zone: z.Name, ts: to})
	}

	if len(pollHostCounts) > 0 {
		hostMap := s.hostLimiter.StageResolve(pollHostCounts)
		for _, zr := range zoneResults {
			counts := make(map[httpMetricKey]float64, len(zr.rawCounts))
			for mk, v := range zr.rawCounts {
				mk.host = hostMap[mk.host]
				counts[mk] += v
			}
			for mk, v := range counts {
				metrics = append(metrics, model.MetricSample{
					Name: "cloudflare_zone_requests_total",
					Help: "Total Cloudflare edge HTTP requests.",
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

	return nil, metrics, firstErr
}

func (s *HTTPGroupsSource) Commit(ctx context.Context) error {
	s.mu.Lock()
	cps := s.pendingCheckpoints
	s.pendingCheckpoints = nil
	s.mu.Unlock()

	s.hostLimiter.Commit()

	var errs []error
	for _, cp := range cps {
		if err := s.store.Set(ctx, cp.key, cp.ts); err != nil {
			s.logger.Warn("failed to persist http_groups checkpoint", "zone", cp.zone, "error", err)
			errs = append(errs, fmt.Errorf("http_groups checkpoint %s: %w", cp.zone, err))
		}
	}
	return errors.Join(errs...)
}

func (s *HTTPGroupsSource) CommitHosts() {
	s.hostLimiter.Commit()
}

func (s *HTTPGroupsSource) Discard() {
	s.mu.Lock()
	s.pendingCheckpoints = nil
	s.mu.Unlock()
	s.hostLimiter.Discard()
}
