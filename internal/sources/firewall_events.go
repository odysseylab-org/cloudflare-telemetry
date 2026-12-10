package sources

import (
	"context"
	"errors"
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
	client      *cloudflare.Client
	store       checkpoint.Store
	zones       []config.ZoneConfig
	cfg         config.FirewallEventsSourceConfig
	logger      *slog.Logger
	now         func() time.Time
	hostLimiter *hostLimiter

	mu                 sync.Mutex
	caps               map[string]*cloudflare.ZoneCapabilities
	lossObserver       LossObserver
	seen               map[string]time.Time
	pendingCheckpoints []pendingCheckpoint
	pendingSeen        map[string]time.Time
	pendingNow         time.Time
}

func NewFirewallEventsSource(
	client *cloudflare.Client,
	store checkpoint.Store,
	zones []config.ZoneConfig,
	cfg config.FirewallEventsSourceConfig,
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
	if cfg.MaxHosts <= 0 {
		cfg.MaxHosts = config.DefaultMaxHosts
	}
	return &FirewallEventsSource{
		client:      client,
		store:       store,
		zones:       zones,
		cfg:         cfg,
		logger:      logger,
		now:         time.Now,
		hostLimiter: newHostLimiter(cfg.MaxHosts, cfg.AllowHosts, logger),
		seen:        make(map[string]time.Time),
	}
}

func (s *FirewallEventsSource) Name() string            { return "firewall_events" }
func (s *FirewallEventsSource) Interval() time.Duration { return s.cfg.Interval }

// SetCapabilities supplies probed per-zone Cloudflare GraphQL retention/span bounds.
func (s *FirewallEventsSource) SetCapabilities(caps map[string]*cloudflare.ZoneCapabilities) {
	s.mu.Lock()
	s.caps = caps
	s.mu.Unlock()
}

// SetLossObserver registers a callback for lossy-boundary metrics.
func (s *FirewallEventsSource) SetLossObserver(fn LossObserver) {
	s.mu.Lock()
	s.lossObserver = fn
	s.mu.Unlock()
}

func (s *FirewallEventsSource) emitLoss(reason string, n float64) {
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

func (s *FirewallEventsSource) zoneBounds(zoneID string) WindowBounds {
	s.mu.Lock()
	c := s.caps[zoneID]
	s.mu.Unlock()
	if c == nil {
		return defaultWindowBounds()
	}
	return windowBoundsFromCap(&c.FirewallEventsAdaptive)
}

type wafMetricKey struct {
	zone    string
	host    string
	country string
	action  string
	source  string
}

func (s *FirewallEventsSource) Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error) {
	s.mu.Lock()
	s.pendingCheckpoints = nil
	s.pendingSeen = nil
	s.pendingNow = time.Time{}
	s.mu.Unlock()
	s.hostLimiter.Discard()

	now := s.now().UTC()
	var (
		events         []model.LogEvent
		metrics        []model.MetricSample
		rawCounts      = make(map[wafMetricKey]float64)
		pollHostCounts = make(map[string]float64)
		batchSeen      = make(map[string]time.Time)
		pendingCP      []pendingCheckpoint
		errs           []error
		minWatermark   time.Time
	)

	for _, z := range s.zones {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if len(events) >= maxEventsPerPoll {
			s.logger.Warn("firewall_events reached per-poll event cap; deferring remaining zones",
				"zone", z.Name, "cap", maxEventsPerPoll)
			s.emitLoss("truncated", 1)
			break
		}

		cpKey := fmt.Sprintf("firewall:%s", z.ID)
		wm, found, err := s.store.Get(ctx, cpKey)
		if err != nil {
			s.logger.Warn("firewall_events checkpoint lookup failed; deferring zone poll",
				"zone", z.Name, "zone_id", z.ID, "error", err)
			errs = append(errs, fmt.Errorf("firewall checkpoint %s: %w", z.Name, err))
			continue
		}

		bounds := normalizeBounds(s.zoneBounds(z.ID))
		floor := retentionFloor(now, bounds)

		var since time.Time
		if found {
			since = wm.UTC()
			if since.Before(floor) {
				skipped := floor.Sub(since)
				s.logger.Warn("firewall_events checkpoint older than Cloudflare retention; clamping window forward",
					"zone", z.Name, "zone_id", z.ID, "skipped", skipped.Round(time.Second).String())
				s.emitLoss("window_clamped", 1)
				since = floor
			}
		} else {
			since = now.Add(-s.cfg.InitialLookback)
			if since.Before(floor) {
				since = floor
			}
		}

		to := now
		if to.Sub(since) > bounds.MaxDuration {
			to = since.Add(bounds.MaxDuration)
		}
		if !since.Before(to) {
			continue
		}
		if minWatermark.IsZero() || since.Before(minWatermark) {
			minWatermark = since
		}
		zoneCutoff := since.Add(-24 * time.Hour)
		if nowCutoff := now.Add(-24 * time.Hour); nowCutoff.Before(zoneCutoff) {
			zoneCutoff = nowCutoff
		}

		cursorSince := since
		var (
			zoneCPTS     time.Time
			zoneRawMaxTS time.Time
			zoneComplete bool
		)

		for page := 1; page <= maxEventPages; page++ {
			if ctx.Err() != nil {
				if page > 1 {
					s.emitLoss("truncated", 1)
				}
				errs = append(errs, ctx.Err())
				break
			}
			if len(events) >= maxEventsPerPoll {
				s.logger.Warn("firewall_events reached per-poll event cap",
					"zone", z.Name, "cap", maxEventsPerPoll)
				s.emitLoss("truncated", 1)
				break
			}

			vars := map[string]any{
				"zoneTag": z.ID,
				"since":   cursorSince.Format(time.RFC3339),
				"until":   to.Format(time.RFC3339),
				"limit":   s.cfg.Limit,
			}
			var resp firewallEventsResponse
			if err := s.client.GraphQL(ctx, firewallEventsQuery, vars, &resp); err != nil {
				s.logger.Warn("firewall_events poll failed for zone",
					"zone", z.Name, "zone_id", z.ID, "page", page, "error", err)
				errs = append(errs, err)
				break
			}

			var (
				pageRawCount int
				pageMaxTS    time.Time
				pageNewMaxTS time.Time
				hitEventCap  bool
			)

			s.mu.Lock()
			for _, zoneData := range resp.Viewer.Zones {
				for _, row := range zoneData.FirewallEventsAdaptive {
					if len(events) >= maxEventsPerPoll {
						hitEventCap = true
						break
					}
					pageRawCount++
					ts := parseTime(row.Datetime, now)
					if ts.After(pageMaxTS) {
						pageMaxTS = ts
					}
					if ts.After(zoneRawMaxTS) {
						zoneRawMaxTS = ts
					}
					dedupeKey := row.RayName + "|" + row.Datetime

					if _, dup := batchSeen[dedupeKey]; dup {
						continue
					}
					if seenAt, dup := s.seen[dedupeKey]; dup && !seenAt.Before(zoneCutoff) {
						continue
					}
					// Store event timestamp (not poll time) for timestamp-ordered eviction.
					batchSeen[dedupeKey] = ts

					if ts.After(pageNewMaxTS) {
						pageNewMaxTS = ts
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
							"client.ip":        row.ClientIP,
							"client.country":   row.ClientCountryName,
							"client.asn":       row.ClientAsn,
							"http.host":        row.ClientRequestHTTPHost,
							"http.method":      row.ClientRequestHTTPMethodName,
							"http.path":        row.ClientRequestPath,
							"http.user_agent":  row.UserAgent,
							"security.action":  row.Action,
							"security.source":  row.Source,
							"security.rule_id": row.RuleID,
						},
					})

					canonHost := model.CanonicalizeHTTPHost(row.ClientRequestHTTPHost)
					mk := wafMetricKey{
						zone:    z.Name,
						host:    canonHost,
						country: row.ClientCountryName,
						action:  row.Action,
						source:  row.Source,
					}
					rawCounts[mk]++
					if canonHost != "" {
						pollHostCounts[canonHost]++
					}
				}
				if hitEventCap {
					break
				}
			}
			s.mu.Unlock()

			// Stage watermark progress after each completed page.
			if pageNewMaxTS.After(zoneCPTS) {
				zoneCPTS = pageNewMaxTS
			} else if pageMaxTS.After(zoneCPTS) {
				zoneCPTS = pageMaxTS
			}

			if hitEventCap {
				s.logger.Warn("firewall_events reached per-poll event cap mid-page; stopping pagination",
					"zone", z.Name, "page", page, "cap", maxEventsPerPoll)
				s.emitLoss("truncated", 1)
				break
			}

			if pageRawCount < s.cfg.Limit {
				zoneComplete = true
				break
			}

			// Full page received: check page cap or advance cursor.
			if page == maxEventPages {
				s.logger.Warn("firewall_events reached max pages per poll; remaining events deferred",
					"zone", z.Name, "pages", maxEventPages, "limit", s.cfg.Limit)
				s.emitLoss("truncated", 1)
				break
			}

			if !pageMaxTS.After(cursorSince) {
				// Anti-wedge rule: >limit events shared a single second; advance +1s.
				nextCursor := cursorSince.Add(time.Second)
				if !pageMaxTS.IsZero() {
					nextCursor = pageMaxTS.Add(time.Second)
				}
				s.logger.Warn("firewall_events hit same-second saturation; advancing cursor +1s",
					"zone", z.Name, "page", page, "limit", s.cfg.Limit, "next_cursor", nextCursor.Format(time.RFC3339))
				s.emitLoss("truncated", 1)
				cursorSince = nextCursor
				if cursorSince.After(zoneCPTS) {
					zoneCPTS = cursorSince
				}
				if !cursorSince.Before(to) {
					break
				}
				continue
			}

			cursorSince = pageMaxTS
			if !cursorSince.Before(to) {
				zoneComplete = true
				break
			}
		}

		if zoneComplete {
			safeTo := to
			if nowMinus1m := now.Add(-time.Minute); safeTo.After(nowMinus1m) {
				safeTo = nowMinus1m
			}
			target := zoneCPTS
			if target.IsZero() && !zoneRawMaxTS.IsZero() {
				target = zoneRawMaxTS
			}
			if safeTo.After(target) && safeTo.After(since) {
				target = safeTo
			}
			if !target.IsZero() {
				pendingCP = append(pendingCP, pendingCheckpoint{key: cpKey, zone: z.Name, ts: target})
			}
		} else if !zoneCPTS.IsZero() {
			pendingCP = append(pendingCP, pendingCheckpoint{key: cpKey, zone: z.Name, ts: zoneCPTS})
		}
	}

	if len(rawCounts) > 0 {
		hostMap := s.hostLimiter.StageResolve(pollHostCounts)
		counts := make(map[wafMetricKey]float64, len(rawCounts))
		for mk, v := range rawCounts {
			if mk.host != "" {
				mk.host = hostMap[mk.host]
			}
			counts[mk] += v
		}
		metrics = make([]model.MetricSample, 0, len(counts))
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
	}

	s.mu.Lock()
	s.pendingCheckpoints = pendingCP
	s.pendingSeen = batchSeen
	if len(pendingCP) > 0 || len(batchSeen) > 0 {
		s.pendingNow = minWatermark
	}
	s.mu.Unlock()

	return events, metrics, errors.Join(errs...)
}

func (s *FirewallEventsSource) Commit(ctx context.Context) error {
	s.mu.Lock()
	cps := s.pendingCheckpoints
	seenBatch := s.pendingSeen
	commitNow := s.pendingNow
	s.pendingCheckpoints = nil
	s.pendingSeen = nil
	s.pendingNow = time.Time{}
	for k, ts := range seenBatch {
		s.seen[k] = ts
	}
	var evicted int
	if !commitNow.IsZero() {
		evicted = pruneSeen(s.seen, commitNow.Add(-24*time.Hour), 50000)
	}
	s.mu.Unlock()

	if evicted > 0 {
		s.emitLoss("dedupe_evict", float64(evicted))
	}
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
		s.logger.Warn("failed to persist firewall checkpoints", "count", len(updates), "error", err)
		return fmt.Errorf("firewall checkpoints: %w", err)
	}
	return nil
}

func (s *FirewallEventsSource) CommitHosts() {
	if overflow := s.hostLimiter.Commit(); overflow > 0 {
		s.emitLoss("host_overflow", overflow)
	}
}

func (s *FirewallEventsSource) Discard() {
	s.mu.Lock()
	s.pendingCheckpoints = nil
	s.pendingSeen = nil
	s.pendingNow = time.Time{}
	s.mu.Unlock()
	s.hostLimiter.Discard()
}

func firewallSeverity(action string) string {
	switch strings.ToLower(action) {
	case "block", "drop", "challenge", "jschallenge", "managed_challenge", "connection_close":
		return "warn"
	default:
		return "info"
	}
}
