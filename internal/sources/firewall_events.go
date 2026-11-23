package sources

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

const firewallEventsQuery = `query ($zoneTag: String!, $since: Time!, $until: Time!, $limit: Int!) {
	viewer {
		zones(filter: { zoneTag: $zoneTag }) {
			firewallEventsAdaptive(
				filter: { datetime_geq: $since, datetime_leq: $until }
				limit: $limit
				orderBy: [datetime_ASC]
			) {
				action
				clientAsn
				clientCountryName
				clientIP
				clientRequestHTTPHost
				clientRequestHTTPMethodName
				clientRequestPath
				datetime
				rayName
				ruleId
				source
				userAgent
			}
		}
	}
}`

type firewallEventRow struct {
	Action                      string `json:"action"`
	ClientAsn                   string `json:"clientAsn"`
	ClientCountryName           string `json:"clientCountryName"`
	ClientIP                    string `json:"clientIP"`
	ClientRequestHTTPHost       string `json:"clientRequestHTTPHost"`
	ClientRequestHTTPMethodName string `json:"clientRequestHTTPMethodName"`
	ClientRequestPath           string `json:"clientRequestPath"`
	Datetime                    string `json:"datetime"`
	RayName                     string `json:"rayName"`
	RuleID                      string `json:"ruleId"`
	Source                      string `json:"source"`
	UserAgent                   string `json:"userAgent"`
}

type firewallEventsResponse struct {
	Viewer struct {
		Zones []struct {
			FirewallEventsAdaptive []firewallEventRow `json:"firewallEventsAdaptive"`
		} `json:"zones"`
	} `json:"viewer"`
}

// FirewallEventsSource polls Cloudflare GraphQL firewallEventsAdaptive (Free+)
// and emits normalized firewall log events plus WAF counter deltas.
type FirewallEventsSource struct {
	client *cloudflare.Client
	store  checkpoint.Store
	zones  []config.ZoneConfig
	cfg    config.EventSourceConfig
	logger *slog.Logger
	now    func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time
}

func NewFirewallEventsSource(
	client *cloudflare.Client,
	store checkpoint.Store,
	zones []config.ZoneConfig,
	cfg config.EventSourceConfig,
	logger *slog.Logger,
) *FirewallEventsSource {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.Limit <= 0 {
		cfg.Limit = 1000
	}
	if cfg.InitialLookback <= 0 {
		cfg.InitialLookback = 24 * time.Hour
	}
	return &FirewallEventsSource{
		client: client,
		store:  store,
		zones:  zones,
		cfg:    cfg,
		logger: logger,
		now:    time.Now,
		seen:   make(map[string]time.Time),
	}
}

func (s *FirewallEventsSource) Name() string            { return "firewall_events" }
func (s *FirewallEventsSource) Interval() time.Duration { return s.cfg.Interval }

type wafMetricKey struct {
	zone    string
	host    string
	country string
	action  string
	source  string
}

func (s *FirewallEventsSource) Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error) {
	now := s.now().UTC()
	var (
		events  []model.LogEvent
		metrics []model.MetricSample
		counts  = make(map[wafMetricKey]float64)
		firstErr error
	)

	s.mu.Lock()
	pruneSeen(s.seen, now.Add(-24*time.Hour), 50000)
	s.mu.Unlock()

	for _, z := range s.zones {
		cpKey := fmt.Sprintf("firewall:%s", z.ID)
		since := now.Add(-s.cfg.InitialLookback)
		if wm, ok := s.store.Get(ctx, cpKey); ok {
			since = wm.UTC()
		}

		vars := map[string]any{
			"zoneTag": z.ID,
			"since":   since.Format(time.RFC3339),
			"until":   now.Format(time.RFC3339),
			"limit":   s.cfg.Limit,
		}
		var resp firewallEventsResponse
		if err := s.client.GraphQL(ctx, firewallEventsQuery, vars, &resp); err != nil {
			s.logger.Warn("firewall_events poll failed for zone", "zone", z.Name, "zone_id", z.ID, "error", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		var maxTS time.Time
		for _, zoneData := range resp.Viewer.Zones {
			for _, row := range zoneData.FirewallEventsAdaptive {
				dedupeKey := row.RayName + "|" + row.Datetime
				ts := parseTime(row.Datetime, now)

				s.mu.Lock()
				if _, dup := s.seen[dedupeKey]; dup {
					s.mu.Unlock()
					continue
				}
				s.seen[dedupeKey] = now
				s.mu.Unlock()

				if ts.After(maxTS) {
					maxTS = ts
				}

				rayID := model.NormalizeRayID(row.RayName)
				sev := firewallSeverity(row.Action)
				msg := fmt.Sprintf("WAF %s (%s) %s %s%s from %s",
					row.Action, row.Source, row.ClientRequestHTTPMethodName,
					row.ClientRequestHTTPHost, row.ClientRequestPath, row.ClientIP)

				events = append(events, model.LogEvent{
					Timestamp: ts,
					Dataset:   "firewall",
					Zone:      z.Name,
					ZoneID:    z.ID,
					RayID:     rayID,
					Severity:  sev,
					Message:   msg,
					Attributes: map[string]any{
						"client.ip":       row.ClientIP,
						"client.country":  row.ClientCountryName,
						"client.asn":      row.ClientAsn,
						"http.host":       row.ClientRequestHTTPHost,
						"http.method":     row.ClientRequestHTTPMethodName,
						"http.path":       row.ClientRequestPath,
						"http.user_agent": row.UserAgent,
						"security.action": row.Action,
						"security.source": row.Source,
						"security.rule_id": row.RuleID,
					},
				})

				mk := wafMetricKey{
					zone:    z.Name,
					host:    row.ClientRequestHTTPHost,
					country: row.ClientCountryName,
					action:  row.Action,
					source:  row.Source,
				}
				counts[mk]++
			}
		}

		if !maxTS.IsZero() {
			if err := s.store.Set(ctx, cpKey, maxTS); err != nil {
				s.logger.Warn("failed to persist firewall checkpoint", "zone", z.Name, "error", err)
			}
		} else if safeAdvance := now.Add(-time.Minute); safeAdvance.After(since) {
			if err := s.store.Set(ctx, cpKey, safeAdvance); err != nil {
				s.logger.Warn("failed to advance idle firewall checkpoint", "zone", z.Name, "error", err)
			}
		}
	}

	for mk, v := range counts {
		metrics = append(metrics, model.MetricSample{
			Name: "cloudflare_zone_waf_events_total",
			Help: "Total Cloudflare WAF and firewall events.",
			Type: model.MetricCounter,
			Labels: map[string]string{
				"zone":      mk.zone,
				"http_host": mk.host,
				"country":   mk.country,
				"action":    mk.action,
				"source":    mk.source,
			},
			Value:     v,
			Timestamp: now,
		})
	}

	return events, metrics, firstErr
}

func firewallSeverity(action string) string {
	switch strings.ToLower(action) {
	case "block", "drop", "challenge", "jschallenge", "managed_challenge", "connection_close":
		return "warn"
	default:
		return "info"
	}
}
