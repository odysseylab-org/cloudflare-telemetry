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

const maxAccessRequestPages = 10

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
	cutoff := now.Add(-24 * time.Hour)
	cpKey := fmt.Sprintf("access:%s", s.accountID)

	since := now.Add(-s.cfg.InitialLookback)
	if wm, ok := s.store.Get(ctx, cpKey); ok {
		since = wm.UTC()
	}

	path := fmt.Sprintf("/accounts/%s/access/logs/access_requests", url.PathEscape(s.accountID))

	cursorSince := since
	usePageParam := false
	var allRecords []accessRequestRecord
	for page := 1; page <= maxAccessRequestPages; page++ {
		if ctx.Err() != nil {
			if page == 1 {
				return nil, nil, ctx.Err()
			}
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
			s.logger.Warn("access_requests pagination stopped early after error", "page", page, "error", err)
			return nil, nil, err
		}
		if !env.Success {
			return nil, nil, fmt.Errorf("cloudflare access_requests returned success=false")
		}

		allRecords = append(allRecords, env.Result...)

		if len(env.Result) == 0 {
			break
		}
		if env.ResultInfo.TotalPages > 0 {
			if page >= env.ResultInfo.TotalPages {
				break
			}
			usePageParam = true
			continue
		}
		if len(env.Result) < s.cfg.Limit {
			break
		}

		var pageMaxTS time.Time
		for _, rec := range env.Result {
			ts := parseTime(rec.CreatedAt, time.Time{})
			if ts.After(pageMaxTS) {
				pageMaxTS = ts
			}
		}
		if !pageMaxTS.After(cursorSince) || !pageMaxTS.Before(now) {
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
		batchSeen[dedupeKey] = now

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
	if !maxTS.IsZero() {
		pendingCP = &pendingCheckpoint{key: cpKey, ts: maxTS}
	} else if !rawMaxTS.IsZero() {
		pendingCP = &pendingCheckpoint{key: cpKey, ts: rawMaxTS}
	} else if safeAdvance := now.Add(-time.Minute); safeAdvance.After(since) {
		pendingCP = &pendingCheckpoint{key: cpKey, ts: safeAdvance}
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
	s.pendingNow = now
	s.mu.Unlock()

	return events, metrics, nil
}

func (s *AccessRequestsSource) Commit(ctx context.Context) error {
	s.mu.Lock()
	cp := s.pendingCheckpoint
	seenBatch := s.pendingSeen
	commitNow := s.pendingNow
	s.pendingCheckpoint = nil
	s.pendingSeen = nil
	s.pendingNow = time.Time{}
	if !commitNow.IsZero() {
		pruneSeen(s.seen, commitNow.Add(-24*time.Hour), 50000)
	}
	for k, ts := range seenBatch {
		s.seen[k] = ts
	}
	s.mu.Unlock()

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
