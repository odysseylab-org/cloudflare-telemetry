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

type accessRequestsEnvelope struct {
	Success bool                  `json:"success"`
	Result  []accessRequestRecord `json:"result"`
}

// AccessRequestsSource polls REST GET /accounts/{id}/access/logs/access_requests.
type AccessRequestsSource struct {
	client    *cloudflare.Client
	store     checkpoint.Store
	accountID string
	cfg       config.EventSourceConfig
	logger    *slog.Logger
	now       func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time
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
	if s.accountID == "" {
		return nil, nil, nil
	}
	now := s.now().UTC()
	cpKey := fmt.Sprintf("access:%s", s.accountID)

	since := now.Add(-s.cfg.InitialLookback)
	if wm, ok := s.store.Get(ctx, cpKey); ok {
		since = wm.UTC()
	}

	s.mu.Lock()
	pruneSeen(s.seen, now.Add(-24*time.Hour), 50000)
	s.mu.Unlock()

	path := fmt.Sprintf("/accounts/%s/access/logs/access_requests", url.PathEscape(s.accountID))
	q := url.Values{
		"since":     {since.Format(time.RFC3339)},
		"until":     {now.Format(time.RFC3339)},
		"limit":     {strconv.Itoa(s.cfg.Limit)},
		"direction": {"asc"},
	}

	var env accessRequestsEnvelope
	if err := s.client.GetREST(ctx, path, q, &env); err != nil {
		return nil, nil, err
	}

	var (
		events []model.LogEvent
		counts = make(map[accessMetricKey]float64)
		maxTS  time.Time
	)

	for _, rec := range env.Result {
		dedupeKey := rec.RayID + "|" + rec.CreatedAt + "|" + rec.AppUID + "|" + rec.UserEmail
		ts := parseTime(rec.CreatedAt, now)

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

	if !maxTS.IsZero() {
		if err := s.store.Set(ctx, cpKey, maxTS); err != nil {
			s.logger.Warn("failed to persist access_requests checkpoint", "error", err)
		}
	} else if safeAdvance := now.Add(-time.Minute); safeAdvance.After(since) {
		if err := s.store.Set(ctx, cpKey, safeAdvance); err != nil {
			s.logger.Warn("failed to advance idle access_requests checkpoint", "error", err)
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

	return events, metrics, nil
}
