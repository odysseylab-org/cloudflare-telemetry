package checkpoint

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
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
	baseURL  string
	job      string
	tenantID string
	http     *http.Client
	logger   *slog.Logger
	now      func() time.Time

	mu     sync.RWMutex
	cache  map[string]time.Time
	probed map[string]bool
}

// NewLokiStore creates a Loki-backed stateless checkpoint store.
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
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	transport.MaxIdleConnsPerHost = 16
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &LokiStore{
		baseURL: strings.TrimRight(lokiURL, "/"),
		job:     job,
		http: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		logger: logger,
		now:    time.Now,
		cache:  make(map[string]time.Time),
		probed: make(map[string]bool),
	}, nil
}

// SetTenantID configures an optional X-Scope-OrgID header for multi-tenant Loki clusters.
func (s *LokiStore) SetTenantID(tenantID string) {
	s.tenantID = strings.TrimSpace(tenantID)
}

func (s *LokiStore) Get(ctx context.Context, key string) (time.Time, bool) {
	s.mu.RLock()
	if ts, ok := s.cache[key]; ok {
		s.mu.RUnlock()
		return ts, true
	}
	if s.probed[key] {
		s.mu.RUnlock()
		return time.Time{}, false
	}
	s.mu.RUnlock()

	ts, found, err := s.queryLatest(ctx, key)
	if err != nil {
		s.logger.Warn("loki checkpoint lookup failed, will retry on next poll",
			"key", key, "error", err)
		return time.Time{}, false
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// Respect a concurrent Set that may have raced with the HTTP query.
	if existing, ok := s.cache[key]; ok {
		return existing, true
	}
	s.probed[key] = true
	if found {
		s.cache[key] = ts
		return ts, true
	}
	return time.Time{}, false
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

func (s *LokiStore) queryLatest(ctx context.Context, key string) (time.Time, bool, error) {
	dataset := key
	scope := ""
	if idx := strings.IndexByte(key, ':'); idx > 0 {
		dataset = key[:idx]
		scope = key[idx+1:]
	}

	// Build LogQL selector. When scope looks like a DNS zone name (contains '.'),
	// filter on the low-cardinality `zone` stream label written by LokiSink so
	// multi-zone checkpoints never collide.
	logql := fmt.Sprintf(`{job=%q,dataset=%q}`, s.job, dataset)
	if strings.Contains(scope, ".") {
		logql = fmt.Sprintf(`{job=%q,dataset=%q,zone=%q}`, s.job, dataset, scope)
	}

	end := s.now().UTC()
	for _, lookback := range lokiProgressiveLookbacks {
		ts, found, err := s.queryRangeWindow(ctx, logql, end.Add(-lookback), end)
		if err != nil {
			return time.Time{}, false, err
		}
		if found {
			return ts, true, nil
		}
	}
	return time.Time{}, false, nil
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

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return time.Time{}, false, err
	}
	req.Header.Set("Accept", "application/json")
	if s.tenantID != "" {
		req.Header.Set("X-Scope-OrgID", s.tenantID)
	}

	resp, err := s.http.Do(req)
	if err != nil {
		return time.Time{}, false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return time.Time{}, false, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return time.Time{}, false, fmt.Errorf("loki query_range HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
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
