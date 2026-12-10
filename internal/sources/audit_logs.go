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

type auditLogRecord struct {
	ID     string `json:"id"`
	When   string `json:"when"`
	Action struct {
		Type   string `json:"type"`
		Result bool   `json:"result"`
	} `json:"action"`
	Actor struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		IP    string `json:"ip"`
		Type  string `json:"type"`
	} `json:"actor"`
	Interface string `json:"interface"`
	Resource  struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	} `json:"resource"`
}

type auditLogsResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
}

type auditLogsEnvelope struct {
	Success    bool                `json:"success"`
	Result     []auditLogRecord    `json:"result"`
	ResultInfo auditLogsResultInfo `json:"result_info"`
}

// AuditLogsSource polls REST GET /accounts/{id}/audit_logs.
type AuditLogsSource struct {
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

func NewAuditLogsSource(
	client *cloudflare.Client,
	store checkpoint.Store,
	accountID string,
	cfg config.EventSourceConfig,
	logger *slog.Logger,
) *AuditLogsSource {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.Limit <= 0 {
		cfg.Limit = 200
	}
	if cfg.InitialLookback <= 0 {
		cfg.InitialLookback = 24 * time.Hour
	}
	return &AuditLogsSource{
		client:    client,
		store:     store,
		accountID: accountID,
		cfg:       cfg,
		logger:    logger,
		now:       time.Now,
		seen:      make(map[string]time.Time),
	}
}

func (s *AuditLogsSource) Name() string            { return "audit_logs" }
func (s *AuditLogsSource) Interval() time.Duration { return s.cfg.Interval }

// SetLossObserver registers a callback for lossy-boundary metrics.
func (s *AuditLogsSource) SetLossObserver(fn LossObserver) {
	s.mu.Lock()
	s.lossObserver = fn
	s.mu.Unlock()
}

func (s *AuditLogsSource) emitLoss(reason string, n float64) {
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

type auditMetricKey struct {
	account string
	action  string
	iface   string
}

func (s *AuditLogsSource) Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error) {
	s.mu.Lock()
	s.pendingCheckpoint = nil
	s.pendingSeen = nil
	s.pendingNow = time.Time{}
	s.mu.Unlock()

	if s.accountID == "" {
		return nil, nil, nil
	}
	now := s.now().UTC()
	cpKey := fmt.Sprintf("audit:%s", s.accountID)

	wm, found, err := s.store.Get(ctx, cpKey)
	if err != nil {
		return nil, nil, fmt.Errorf("audit_logs checkpoint: %w", err)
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

	perPage := s.cfg.Limit
	if perPage > 1000 {
		perPage = 1000
	}
	path := fmt.Sprintf("/accounts/%s/audit_logs", url.PathEscape(s.accountID))

	var (
		allRecords []auditLogRecord
		pageErr    error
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
			s.logger.Warn("audit_logs reached per-poll event cap", "cap", maxEventsPerPoll)
			s.emitLoss("truncated", 1)
			break
		}
		q := url.Values{
			"since":     {since.Format(time.RFC3339)},
			"before":    {now.Format(time.RFC3339)},
			"per_page":  {strconv.Itoa(perPage)},
			"direction": {"asc"},
			"page":      {strconv.Itoa(page)},
		}

		var env auditLogsEnvelope
		if err := s.client.GetREST(ctx, path, q, &env); err != nil {
			if page == 1 {
				return nil, nil, err
			}
			s.logger.Warn("audit_logs pagination stopped early after error; delivering completed pages",
				"page", page, "error", err)
			pageErr = err
			break
		}
		if !env.Success {
			err := fmt.Errorf("cloudflare audit_logs returned success=false")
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
			s.logger.Warn("audit_logs reached per-poll event cap mid-page", "page", page, "cap", maxEventsPerPoll)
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
				s.logger.Warn("audit_logs reached max pages per poll",
					"pages", maxEventPages, "total_pages", env.ResultInfo.TotalPages)
				s.emitLoss("truncated", 1)
				break
			}
		} else if len(env.Result) < perPage {
			break
		} else if page == maxEventPages {
			s.logger.Warn("audit_logs reached max pages per poll with full page",
				"pages", maxEventPages, "per_page", perPage)
			s.emitLoss("truncated", 1)
			break
		}
	}

	var (
		events    []model.LogEvent
		counts    = make(map[auditMetricKey]float64)
		batchSeen = make(map[string]time.Time)
		maxTS     time.Time
		rawMaxTS  time.Time
	)

	s.mu.Lock()
	for _, rec := range allRecords {
		ts := parseTime(rec.When, now)
		if ts.After(rawMaxTS) {
			rawMaxTS = ts
		}
		dedupeKey := rec.ID
		if dedupeKey == "" {
			dedupeKey = rec.When + "|" + rec.Action.Type + "|" + rec.Resource.ID
		}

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
		if !rec.Action.Result {
			sev = "warn"
		}
		events = append(events, model.LogEvent{
			Timestamp: ts,
			Dataset:   "audit",
			AccountID: s.accountID,
			Severity:  sev,
			Message: fmt.Sprintf("Audit %s on %s/%s by %s via %s",
				rec.Action.Type, rec.Resource.Type, rec.Resource.ID, rec.Actor.Email, rec.Interface),
			Attributes: map[string]any{
				"audit.id":        rec.ID,
				"audit.action":    rec.Action.Type,
				"audit.interface": rec.Interface,
				"actor.email":     rec.Actor.Email,
				"resource.type":   rec.Resource.Type,
				"resource.id":     rec.Resource.ID,
			},
		})

		mk := auditMetricKey{
			account: s.accountID,
			action:  rec.Action.Type,
			iface:   rec.Interface,
		}
		counts[mk]++
	}
	s.mu.Unlock()

	var pendingCP *pendingCheckpoint
	if !maxTS.IsZero() {
		pendingCP = &pendingCheckpoint{key: cpKey, ts: maxTS}
	} else if !rawMaxTS.IsZero() {
		pendingCP = &pendingCheckpoint{key: cpKey, ts: rawMaxTS}
	} else if pageErr == nil {
		if safeAdvance := now.Add(-time.Minute); safeAdvance.After(since) {
			pendingCP = &pendingCheckpoint{key: cpKey, ts: safeAdvance}
		}
	}

	metrics := make([]model.MetricSample, 0, len(counts))
	for mk, v := range counts {
		metrics = append(metrics, model.MetricSample{
			Name: "cloudflare_audit_events_total",
			Help: "Total Cloudflare account audit log events.",
			Type: model.MetricCounter,
			Labels: map[string]string{
				"account":   mk.account,
				"action":    mk.action,
				"interface": mk.iface,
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

func (s *AuditLogsSource) Commit(ctx context.Context) error {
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
			s.logger.Warn("failed to persist audit_logs checkpoint", "error", err)
			return fmt.Errorf("audit_logs checkpoint: %w", err)
		}
	}
	return nil
}

func (s *AuditLogsSource) Discard() {
	s.mu.Lock()
	s.pendingCheckpoint = nil
	s.pendingSeen = nil
	s.pendingNow = time.Time{}
	s.mu.Unlock()
}
