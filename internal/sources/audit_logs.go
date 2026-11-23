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

type auditLogsEnvelope struct {
	Success bool             `json:"success"`
	Result  []auditLogRecord `json:"result"`
}

// AuditLogsSource polls REST GET /accounts/{id}/audit_logs.
type AuditLogsSource struct {
	client    *cloudflare.Client
	store     checkpoint.Store
	accountID string
	cfg       config.EventSourceConfig
	logger    *slog.Logger
	now       func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time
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

type auditMetricKey struct {
	account string
	action  string
	iface   string
}

func (s *AuditLogsSource) Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error) {
	if s.accountID == "" {
		return nil, nil, nil
	}
	now := s.now().UTC()
	cpKey := fmt.Sprintf("audit:%s", s.accountID)

	since := now.Add(-s.cfg.InitialLookback)
	if wm, ok := s.store.Get(ctx, cpKey); ok {
		since = wm.UTC()
	}

	s.mu.Lock()
	pruneSeen(s.seen, now.Add(-24*time.Hour), 50000)
	s.mu.Unlock()

	perPage := s.cfg.Limit
	if perPage > 1000 {
		perPage = 1000
	}
	path := fmt.Sprintf("/accounts/%s/audit_logs", url.PathEscape(s.accountID))
	q := url.Values{
		"since":     {since.Format(time.RFC3339)},
		"before":    {now.Format(time.RFC3339)},
		"per_page":  {strconv.Itoa(perPage)},
		"direction": {"asc"},
	}

	var env auditLogsEnvelope
	if err := s.client.GetREST(ctx, path, q, &env); err != nil {
		return nil, nil, err
	}

	var (
		events []model.LogEvent
		counts = make(map[auditMetricKey]float64)
		maxTS  time.Time
	)

	for _, rec := range env.Result {
		dedupeKey := rec.ID
		if dedupeKey == "" {
			dedupeKey = rec.When + "|" + rec.Action.Type + "|" + rec.Resource.ID
		}
		ts := parseTime(rec.When, now)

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

	if !maxTS.IsZero() {
		if err := s.store.Set(ctx, cpKey, maxTS); err != nil {
			s.logger.Warn("failed to persist audit_logs checkpoint", "error", err)
		}
	} else if safeAdvance := now.Add(-time.Minute); safeAdvance.After(since) {
		if err := s.store.Set(ctx, cpKey, safeAdvance); err != nil {
			s.logger.Warn("failed to advance idle audit_logs checkpoint", "error", err)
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

	return events, metrics, nil
}
