package checkpoint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/httpclient"
)

var lokiProgressiveLookbacks = []time.Duration{
	24 * time.Hour,
	7 * 24 * time.Hour,
	30 * 24 * time.Hour,
}

// LokiStore is a stateless checkpoint store that queries Loki on the first Get for a
// "<dataset>:<scope>" key to resume from the latest ingested log timestamp, then caches
// watermarks in memory.
type LokiStore struct {
	baseURL string
	job     string
	http    *http.Client
	logger  *slog.Logger
	now     func() time.Time

	mu          sync.RWMutex
	tenantID    string
	headers     map[string]string
	maxLookback time.Duration
	zoneNames   map[string]string
	redactor    *httpclient.Redactor
	opObserver  func(op string, err error)
	retryCfg    httpclient.RetryConfig

	cache  map[string]time.Time
	probed map[string]bool
}

// NewLokiStore creates a Loki-backed stateless checkpoint store using internal/httpclient.
func NewLokiStore(lokiURL, job string, logger *slog.Logger) (*LokiStore, error) {
	if strings.TrimSpace(lokiURL) == "" {
		return nil, errors.New("loki checkpoint url is required")
	}
	if job == "" {
		job = "cloudflare"
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &LokiStore{
		baseURL:  strings.TrimRight(lokiURL, "/"),
		job:      job,
		http:     httpclient.NewClient(httpclient.ClientOptions{Timeout: 10 * time.Second}),
		logger:   logger,
		now:      time.Now,
		redactor: httpclient.NewRedactor(),
		retryCfg: httpclient.RetryConfig{
			MaxAttempts:       3,
			BaseDelay:         time.Second,
			MaxErrorBodyBytes: httpclient.DefaultMaxErrorBodyBytes,
			MaxResponseBytes:  2 << 20,
		},
		cache:  make(map[string]time.Time),
		probed: make(map[string]bool),
	}, nil
}

// SetRedactor attaches a shared credential redactor.
func (s *LokiStore) SetRedactor(r *httpclient.Redactor) {
	if r == nil {
		return
	}
	s.mu.Lock()
	s.redactor = r
	for k, v := range s.headers {
		if httpclient.IsGlobalSecretHeaderName(k) {
			r.Add(v)
		}
	}
	s.mu.Unlock()
}

// SetHeaders configures optional custom HTTP headers for Loki queries.
func (s *LokiStore) SetHeaders(headers map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(headers) == 0 {
		s.headers = nil
		return
	}
	cloned := make(map[string]string, len(headers))
	for k, v := range headers {
		cloned[k] = v
		if s.redactor != nil && httpclient.IsGlobalSecretHeaderName(k) {
			s.redactor.Add(v)
		}
	}
	s.headers = cloned
}

// SetTenantID configures an optional X-Scope-OrgID header for multi-tenant Loki clusters.
// When trimmed non-empty, it overrides any case-insensitive X-Scope-OrgID key in custom headers.
func (s *LokiStore) SetTenantID(tenantID string) {
	s.mu.Lock()
	s.tenantID = strings.TrimSpace(tenantID)
	s.mu.Unlock()
}

// SetMaxLookback caps progressive Loki lookback windows (24h, 7d, 30d).
func (s *LokiStore) SetMaxLookback(d time.Duration) {
	s.mu.Lock()
	s.maxLookback = d
	s.mu.Unlock()
}

// SetZoneNames provides a zoneID -> zoneName mapping so zone-scoped keys
// ("<dataset>:<zoneID>") filter Loki streams by the low-cardinality zone label
// while preserving "<dataset>:<zoneID>" checkpoint keys everywhere.
func (s *LokiStore) SetZoneNames(zoneNames map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(zoneNames) == 0 {
		s.zoneNames = nil
		return
	}
	cloned := make(map[string]string, len(zoneNames))
	for id, name := range zoneNames {
		if id != "" && name != "" {
			cloned[id] = name
		}
	}
	s.zoneNames = cloned
}

// SetOpObserver registers an optional callback invoked with ("get", err) for
// Loki checkpoint lookups so callers can record self-telemetry without wrapping Store.
func (s *LokiStore) SetOpObserver(fn func(op string, err error)) {
	s.mu.Lock()
	s.opObserver = fn
	s.mu.Unlock()
}

func (s *LokiStore) Get(ctx context.Context, key string) (time.Time, bool, error) {
	s.mu.RLock()
	if ts, ok := s.cache[key]; ok {
		s.mu.RUnlock()
		return ts, true, nil
	}
	if s.probed[key] {
		s.mu.RUnlock()
		return time.Time{}, false, nil
	}
	obs := s.opObserver
	s.mu.RUnlock()

	ts, found, err := s.queryLatest(ctx, key)
	if obs != nil {
		obs("get", err)
	}
	if err != nil {
		s.logger.Warn("loki checkpoint lookup failed; deferring poll",
			"key", key, "error", err)
		return time.Time{}, false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// Respect a concurrent Set that may have raced with the HTTP query.
	if existing, ok := s.cache[key]; ok {
		return existing, true, nil
	}
	s.probed[key] = true
	if found {
		s.cache[key] = ts
		return ts, true, nil
	}
	return time.Time{}, false, nil
}

func (s *LokiStore) Set(_ context.Context, key string, ts time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cache[key] = ts.UTC()
	s.probed[key] = true
	return nil
}

type lokiQueryRangeResponse struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Stream map[string]string `json:"stream"`
			Values [][]string        `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

func (s *LokiStore) effectiveLookbacks() []time.Duration {
	s.mu.RLock()
	maxLB := s.maxLookback
	s.mu.RUnlock()

	if maxLB <= 0 {
		out := make([]time.Duration, len(lokiProgressiveLookbacks))
		copy(out, lokiProgressiveLookbacks)
		return out
	}

	out := make([]time.Duration, 0, len(lokiProgressiveLookbacks))
	for _, d := range lokiProgressiveLookbacks {
		if d > maxLB {
			d = maxLB
		}
		if len(out) > 0 && out[len(out)-1] == d {
			continue
		}
		out = append(out, d)
	}
	return out
}

func (s *LokiStore) queryLatest(ctx context.Context, key string) (time.Time, bool, error) {
	dataset := key
	scope := ""
	if idx := strings.IndexByte(key, ':'); idx > 0 {
		dataset = key[:idx]
		scope = key[idx+1:]
	}

	s.mu.RLock()
	zoneName := s.zoneNames[scope]
	s.mu.RUnlock()

	logql := fmt.Sprintf(`{job=%q,dataset=%q}`, s.job, dataset)
	if zoneName != "" {
		logql = fmt.Sprintf(`{job=%q,dataset=%q,zone=%q}`, s.job, dataset, zoneName)
	}

	end := s.now().UTC()
	lookbacks := s.effectiveLookbacks()
	for idx, lookback := range lookbacks {
		ts, found, err := s.queryRangeWindow(ctx, logql, end.Add(-lookback), end)
		if err != nil {
			if isLokiRangeLimitError(err) {
				s.logger.Warn("loki checkpoint lookback exceeded server query range limit; configure checkpoint.loki_max_lookback to avoid repeated 400s",
					"key", key, "lookback", lookback.String(), "error", err)
				if idx == 0 && lookback > time.Hour {
					ts1h, found1h, err1h := s.queryRangeWindow(ctx, logql, end.Add(-time.Hour), end)
					if err1h != nil {
						if isLokiRangeLimitError(err1h) {
							return time.Time{}, false, nil
						}
						return time.Time{}, false, err1h
					}
					return ts1h, found1h, nil
				}
				return time.Time{}, false, nil
			}
			return time.Time{}, false, err
		}
		if found {
			return ts, true, nil
		}
	}
	return time.Time{}, false, nil
}

func isLokiRangeLimitError(err error) bool {
	var httpErr *httpclient.HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusBadRequest {
		return false
	}
	msg := strings.ToLower(httpErr.Body)
	return strings.Contains(msg, "max_query_length") ||
		strings.Contains(msg, "query range") ||
		strings.Contains(msg, "exceeds")
}

func (s *LokiStore) queryRangeWindow(ctx context.Context, logql string, start, end time.Time) (time.Time, bool, error) {
	params := url.Values{
		"query":     {logql},
		"limit":     {"1"},
		"direction": {"backward"},
		"start":     {strconv.FormatInt(start.UnixNano(), 10)},
		"end":       {strconv.FormatInt(end.UnixNano(), 10)},
	}
	endpoint := s.baseURL + "/loki/api/v1/query_range?" + params.Encode()

	s.mu.RLock()
	tenantID := s.tenantID
	headers := make(map[string]string, len(s.headers))
	for k, v := range s.headers {
		headers[k] = v
	}
	redactor := s.redactor
	retryCfg := s.retryCfg
	s.mu.RUnlock()

	body, _, _, err := httpclient.Do(ctx, s.http, func(reqCtx context.Context) (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		for k, v := range headers {
			if tenantID != "" && strings.EqualFold(k, "X-Scope-OrgID") {
				continue
			}
			req.Header.Set(k, v)
		}
		req.Header.Set("Accept", "application/json")
		if tenantID != "" {
			req.Header.Set("X-Scope-OrgID", tenantID)
		}
		return req, nil
	}, retryCfg, redactor)
	if err != nil {
		return time.Time{}, false, err
	}

	var parsed lokiQueryRangeResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return time.Time{}, false, fmt.Errorf("decode loki response: %w", err)
	}

	var latest time.Time
	var found bool
	for _, stream := range parsed.Data.Result {
		for _, pair := range stream.Values {
			if len(pair) == 0 {
				continue
			}
			ns, err := strconv.ParseInt(pair[0], 10, 64)
			if err != nil {
				continue
			}
			t := time.Unix(0, ns).UTC()
			if !found || t.After(latest) {
				latest = t
				found = true
			}
		}
	}
	return latest, found, nil
}
