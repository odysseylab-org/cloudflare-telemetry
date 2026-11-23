package sources

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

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

type dnsMetricKey struct {
	zone         string
	queryType    string
	responseCode string
}

func (s *DNSAnalyticsSource) Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error) {
	now := s.now().UTC()
	var (
		metrics  []model.MetricSample
		firstErr error
	)

	for _, z := range s.zones {
		cpKey := fmt.Sprintf("dns_analytics:%s", z.ID)
		from, to, ok := settledWindow(ctx, s.store, cpKey, now, s.cfg.Lag, s.cfg.Interval, time.Second)
		if !ok {
			continue
		}

		vars := map[string]any{
			"zoneTag": z.ID,
			"since":   from.Format(time.RFC3339),
			"until":   to.Format(time.RFC3339),
		}
		var resp dnsAnalyticsResponse
		if err := s.client.GraphQL(ctx, dnsAnalyticsQuery, vars, &resp); err != nil {
			s.logger.Warn("dns_analytics poll failed for zone", "zone", z.Name, "zone_id", z.ID, "error", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		counts := make(map[dnsMetricKey]float64)
		for _, zoneData := range resp.Viewer.Zones {
			for _, row := range zoneData.DNSAnalyticsAdaptiveGroups {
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
				Timestamp: to,
			})
		}

		if err := s.store.Set(ctx, cpKey, to); err != nil {
			s.logger.Warn("failed to persist dns_analytics checkpoint", "zone", z.Name, "error", err)
		}
	}

	return nil, metrics, firstErr
}
