package sources

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

type accessRequestRecord struct {
	Action     string `json:"action"`
	Allowed    bool   `json:"allowed"`
	AppDomain  string `json:"app_domain"`
	AppUID     string `json:"app_uid"`
	Connection string `json:"connection"`
	CreatedAt  string `json:"created_at"`
	IPAddress  string `json:"ip_address"`
	Country    string `json:"country"`
	RayID      string `json:"ray_id"`
	UserEmail  string `json:"user_email"`
	UserUID    string `json:"user_uid"`
}

type accessRequestsResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
}

type accessRequestsEnvelope struct {
	Success    bool                     `json:"success"`
	Result     []accessRequestRecord    `json:"result"`
	ResultInfo accessRequestsResultInfo `json:"result_info"`
}

// AccessRequestsSource polls REST GET /accounts/{id}/access/logs/access_requests.
type AccessRequestsSource struct {
	client    *cloudflare.Client
	store     checkpoint.Store
	accountID string
	cfg       config.EventSourceConfig
	logger    *slog.Logger
	now       func() time.Time

	mu                sync.Mutex
	lossObserver      LossObserver
	seen              map[string]time.Time
	pendingCheckpoint *pendingCheckpoint
	pendingSeen       map[string]time.Time
	pendingNow        time.Time
}

func NewAccessRequestsSource(
	client *cloudflare.Client,
	store checkpoint.Store,
	accountID string,
	cfg config.EventSourceConfig,
	logger *slog.Logger,
) *AccessRequestsSource {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.Limit <= 0 {
		cfg.Limit = 500
	}
	if cfg.InitialLookback <= 0 {
		cfg.InitialLookback = 24 * time.Hour
	}
	return &AccessRequestsSource{
		client:    client,
		store:     store,
		accountID: accountID,
		cfg:       cfg,
		logger:    logger,
		now:       time.Now,
		seen:      make(map[string]time.Time),
	}
}

func (s *AccessRequestsSource) Name() string            { return "access_requests" }
func (s *AccessRequestsSource) Interval() time.Duration { return s.cfg.Interval }

// SetLossObserver registers a callback for lossy-boundary metrics.
func (s *AccessRequestsSource) SetLossObserver(fn LossObserver) {
	s.mu.Lock()
	s.lossObserver = fn
	s.mu.Unlock()
}

func (s *AccessRequestsSource) emitLoss(reason string, n float64) {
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

type accessMetricKey struct {
	account string
	appUID  string
	allowed string
	country string
}

func (s *AccessRequestsSource) Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error) {
	s.mu.Lock()
	s.pendingCheckpoint = nil
	s.pendingSeen = nil
	s.pendingNow = time.Time{}
	s.mu.Unlock()

	if s.accountID == "" {
		return nil, nil, nil
	}
	now := s.now().UTC()
	cpKey := fmt.Sprintf("access:%s", s.accountID)

	wm, found, err := s.store.Get(ctx, cpKey)
	if err != nil {
		return nil, nil, fmt.Errorf("access_requests checkpoint: %w", err)
	}
	since := now.Add(-s.cfg.InitialLookback)
	if found {
		since = wm.UTC()
	}
	pruneRef := now
	if since.Before(pruneRef) {
		pruneRef = since
	}
	cutoff := pruneRef.Add(-24 * time.Hour)

	path := fmt.Sprintf("/accounts/%s/access/logs/access_requests", url.PathEscape(s.accountID))

	cursorSince := since
	usePageParam := false
	var (
		allRecords  []accessRequestRecord
		pageErr     error
		antiWedgeTS time.Time
	)
	for page := 1; page <= maxEventPages; page++ {
		if ctx.Err() != nil {
			if page == 1 {
				return nil, nil, ctx.Err()
			}
			s.emitLoss("truncated", 1)
			pageErr = ctx.Err()
			break
		}
		if len(allRecords) >= maxEventsPerPoll {
			s.logger.Warn("access_requests reached per-poll event cap", "cap", maxEventsPerPoll)
			s.emitLoss("truncated", 1)
			break
		}
		q := url.Values{
			"since":     {cursorSince.Format(time.RFC3339)},
			"until":     {now.Format(time.RFC3339)},
			"limit":     {strconv.Itoa(s.cfg.Limit)},
			"direction": {"asc"},
		}
		if usePageParam {
			q.Set("page", strconv.Itoa(page))
		}

		var env accessRequestsEnvelope
		if err := s.client.GetREST(ctx, path, q, &env); err != nil {
			if page == 1 {
				return nil, nil, err
			}
			s.logger.Warn("access_requests pagination stopped early after error; delivering completed pages",
				"page", page, "error", err)
			pageErr = err
			break
		}
		if !env.Success {
			err := fmt.Errorf("cloudflare access_requests returned success=false")
			if page == 1 {
				return nil, nil, err
			}
			pageErr = err
			break
		}

		remaining := maxEventsPerPoll - len(allRecords)
		hitEventCap := false
		if len(env.Result) > remaining {
			allRecords = append(allRecords, env.Result[:remaining]...)
			hitEventCap = true
		} else {
			allRecords = append(allRecords, env.Result...)
		}

		if hitEventCap {
			s.logger.Warn("access_requests reached per-poll event cap mid-page", "page", page, "cap", maxEventsPerPoll)
			s.emitLoss("truncated", 1)
			break
		}

		if len(env.Result) == 0 {
			break
		}
		if env.ResultInfo.TotalPages > 0 {
			if page >= env.ResultInfo.TotalPages {
				break
			}
			if page == maxEventPages {
				s.logger.Warn("access_requests reached max pages per poll",
					"pages", maxEventPages, "total_pages", env.ResultInfo.TotalPages)
				s.emitLoss("truncated", 1)
				break
			}
			usePageParam = true
			continue
		}
		if len(env.Result) < s.cfg.Limit {
			break
		}
		if page == maxEventPages {
			s.logger.Warn("access_requests reached max pages per poll with full page",
				"pages", maxEventPages, "limit", s.cfg.Limit)
			s.emitLoss("truncated", 1)
			break
		}

		var pageMaxTS time.Time
		for _, rec := range env.Result {
			ts := parseTime(rec.CreatedAt, time.Time{})
			if ts.After(pageMaxTS) {
				pageMaxTS = ts
			}
		}
		if !pageMaxTS.After(cursorSince) {
			nextCursor := cursorSince.Add(time.Second)
			if !pageMaxTS.IsZero() {
				nextCursor = pageMaxTS.Add(time.Second)
			}
			s.logger.Warn("access_requests hit same-second saturation; advancing cursor +1s",
				"page", page, "limit", s.cfg.Limit, "next_cursor", nextCursor.Format(time.RFC3339))
			s.emitLoss("truncated", 1)
			cursorSince = nextCursor
			antiWedgeTS = nextCursor
			usePageParam = false
			if !cursorSince.Before(now) {
				break
			}
			continue
		}
		if !pageMaxTS.Before(now) {
			break
		}
		cursorSince = pageMaxTS
		usePageParam = false
	}

	var (
		events    []model.LogEvent
		counts    = make(map[accessMetricKey]float64)
		batchSeen = make(map[string]time.Time)
		maxTS     time.Time
		rawMaxTS  time.Time
	)

	s.mu.Lock()
	for _, rec := range allRecords {
		ts := parseTime(rec.CreatedAt, now)
		if ts.After(rawMaxTS) {
			rawMaxTS = ts
		}
		dedupeKey := rec.RayID + "|" + rec.CreatedAt + "|" + rec.AppUID + "|" + rec.UserEmail

		if _, dup := batchSeen[dedupeKey]; dup {
			continue
		}
		if seenAt, dup := s.seen[dedupeKey]; dup && !seenAt.Before(cutoff) {
			continue
		}
		batchSeen[dedupeKey] = ts

		if ts.After(maxTS) {
			maxTS = ts
		}

		sev := "info"
		if !rec.Allowed {
			sev = "warn"
		}
		attrs := map[string]any{
			"user.email":     rec.UserEmail,
			"access.allowed": rec.Allowed,
			"access.app_uid": rec.AppUID,
			"client.ip":      rec.IPAddress,
			"client.country": rec.Country,
			"access.action":  rec.Action,
		}
		if rec.AppDomain != "" {
			attrs["access.app_domain"] = rec.AppDomain
		}

		events = append(events, model.LogEvent{
			Timestamp:  ts,
			Dataset:    "access",
			AccountID:  s.accountID,
			RayID:      model.NormalizeRayID(rec.RayID),
			Severity:   sev,
			Message:    fmt.Sprintf("Access %s allowed=%t user=%s app=%s ip=%s", rec.Action, rec.Allowed, rec.UserEmail, rec.AppUID, rec.IPAddress),
			Attributes: attrs,
		})

		mk := accessMetricKey{
			account: s.accountID,
			appUID:  rec.AppUID,
			allowed: boolLabel(rec.Allowed),
			country: rec.Country,
		}
		counts[mk]++
	}
	s.mu.Unlock()

	var pendingCP *pendingCheckpoint
	bestTS := maxTS
	if rawMaxTS.After(bestTS) {
		bestTS = rawMaxTS
	}
	if antiWedgeTS.After(bestTS) {
		bestTS = antiWedgeTS
	}
	if !bestTS.IsZero() {
		pendingCP = &pendingCheckpoint{key: cpKey, ts: bestTS}
	} else if pageErr == nil {
		if safeAdvance := now.Add(-time.Minute); safeAdvance.After(since) {
			pendingCP = &pendingCheckpoint{key: cpKey, ts: safeAdvance}
		}
	}

	metrics := make([]model.MetricSample, 0, len(counts))
	for mk, v := range counts {
		metrics = append(metrics, model.MetricSample{
			Name: "cloudflare_access_requests_total",
			Help: "Total Cloudflare Access authentication requests.",
			Type: model.MetricCounter,
			Labels: map[string]string{
				"account": mk.account,
				"app_uid": mk.appUID,
				"allowed": mk.allowed,
				"country": mk.country,
			},
			Value:     v,
			Timestamp: now,
		})
	}

	s.mu.Lock()
	s.pendingCheckpoint = pendingCP
	s.pendingSeen = batchSeen
	s.pendingNow = pruneRef
	s.mu.Unlock()

	return events, metrics, pageErr
}

func (s *AccessRequestsSource) Commit(ctx context.Context) error {
	s.mu.Lock()
	cp := s.pendingCheckpoint
	seenBatch := s.pendingSeen
	commitNow := s.pendingNow
	s.pendingCheckpoint = nil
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

	if cp != nil {
		if err := s.store.Set(ctx, cp.key, cp.ts); err != nil {
			s.logger.Warn("failed to persist access_requests checkpoint", "error", err)
			return fmt.Errorf("access_requests checkpoint: %w", err)
		}
	}
	return nil
}

func (s *AccessRequestsSource) Discard() {
	s.mu.Lock()
	s.pendingCheckpoint = nil
	s.pendingSeen = nil
	s.pendingNow = time.Time{}
	s.mu.Unlock()
}
