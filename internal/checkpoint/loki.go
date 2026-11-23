package checkpoint

import (
	"context"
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

const lokiLookback = 30 * 24 * time.Hour

// LokiStore is a stateless checkpoint store that queries Loki on the first Get for a
// "<dataset>:<scope>" key to resume from the latest ingested log timestamp, then caches
// watermarks in memory.
type LokiStore struct {
	baseURL string
	job     string
	http    *http.Client
	logger  *slog.Logger
	now     func() time.Time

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
	return &LokiStore{
		baseURL: strings.TrimRight(lokiURL, "/"),
		job:     job,
		http: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
		},
		logger: logger,
		now:    time.Now,
		cache:  make(map[string]time.Time),
		probed: make(map[string]bool),
	}, nil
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
		s.logger.Warn("loki checkpoint lookup failed, starting from initial lookback",
			"key", key, "error", err)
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
	if idx := strings.IndexByte(key, ':'); idx > 0 {
		dataset = key[:idx]
	}

	end := s.now().UTC()
	start := end.Add(-lokiLookback)

	logql := fmt.Sprintf(`{job=%q,dataset=%q}`, s.job, dataset)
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

	resp, err := s.http.Do(req)
	if err != nil {
		return time.Time{}, false, err
	}
	defer resp.Body.Close()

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
