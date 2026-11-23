package sources

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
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
	client     *cloudflare.Client
	store      checkpoint.Store
	zones      []config.ZoneConfig
	cfg        config.HTTPGroupsSourceConfig
	dimensions []string
	logger     *slog.Logger
	now        func() time.Time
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
	dims := sanitizeDimensions(cfg.Dimensions)
	if len(dims) == 0 {
		dims = append([]string(nil), config.DefaultHTTPDimensions...)
	}
	return &HTTPGroupsSource{
		client:     client,
		store:      store,
		zones:      zones,
		cfg:        cfg,
		dimensions: dims,
		logger:     logger,
		now:        time.Now,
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

func (s *HTTPGroupsSource) Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error) {
	now := s.now().UTC()
	query := s.buildQuery()
	var (
		metrics  []model.MetricSample
		firstErr error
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

		counts := make(map[httpMetricKey]float64)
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
				counts[mk] += float64(row.Count)
			}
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
				Timestamp: to,
			})
		}

		if err := s.store.Set(ctx, cpKey, to); err != nil {
			s.logger.Warn("failed to persist http_groups checkpoint", "zone", z.Name, "error", err)
		}
	}

	return nil, metrics, firstErr
}
