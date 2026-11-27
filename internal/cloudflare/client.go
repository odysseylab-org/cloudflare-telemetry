package cloudflare

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client is a minimal, proxy-aware Cloudflare v4 REST + GraphQL API client.
// It never includes the bearer token in error messages and refuses unchecked redirects.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

type APIError struct {
	StatusCode int
	Method     string
	Path       string
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("cloudflare %s %s failed (HTTP %d): %s", e.Method, e.Path, e.StatusCode, e.Body)
}

// IsAuthOrPlanError returns true for HTTP 401/403 responses indicating missing token permissions or plan limits.
func IsAuthOrPlanError(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden
	}
	return false
}

func NewClient(baseURL, token string, timeout time.Duration) *Client {
	if baseURL == "" {
		baseURL = "https://api.cloudflare.com/client/v4"
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	transport.MaxIdleConnsPerHost = 16
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		http: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

type Zone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Plan struct {
		Name string `json:"name"`
	} `json:"plan"`
}

type restEnvelope[T any] struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result     T `json:"result"`
	ResultInfo struct {
		Page       int `json:"page"`
		PerPage    int `json:"per_page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

// DiscoverZones lists all active zones visible to the API token, paginating across all pages.
func (c *Client) DiscoverZones(ctx context.Context) ([]Zone, error) {
	const (
		perPage  = 50
		maxPages = 20
	)
	var all []Zone
	for page := 1; page <= maxPages; page++ {
		var env restEnvelope[[]Zone]
		q := url.Values{
			"status":   {"active"},
			"per_page": {strconv.Itoa(perPage)},
			"page":     {strconv.Itoa(page)},
		}
		if err := c.GetREST(ctx, "/zones", q, &env); err != nil {
			return nil, err
		}
		if !env.Success {
			return nil, fmt.Errorf("cloudflare /zones returned success=false: %v", env.Errors)
		}
		all = append(all, env.Result...)
		if env.ResultInfo.TotalPages > 0 {
			if page >= env.ResultInfo.TotalPages {
				break
			}
		} else if len(env.Result) < perPage {
			break
		}
	}
	return all, nil
}

// GetREST performs a GET request against a Cloudflare v4 REST path with 408/429/5xx retry.
func (c *Client) GetREST(ctx context.Context, path string, query url.Values, out any) error {
	fullURL := c.baseURL + path
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}
	return c.doJSON(ctx, http.MethodGet, path, fullURL, nil, out)
}

type graphQLRequest struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables,omitempty"`
}

type GraphQLError struct {
	Message string `json:"message"`
	Path    []any  `json:"path,omitempty"`
}

type GraphQLResponse struct {
	Data   json.RawMessage `json:"data"`
	Errors []GraphQLError  `json:"errors"`
}

// GraphQL executes a GraphQL Analytics query against /graphql.
func (c *Client) GraphQL(ctx context.Context, query string, variables map[string]any, out any) error {
	payload, err := json.Marshal(graphQLRequest{Query: query, Variables: variables})
	if err != nil {
		return fmt.Errorf("marshal graphql request: %w", err)
	}
	var resp GraphQLResponse
	if err := c.doJSON(ctx, http.MethodPost, "/graphql", c.baseURL+"/graphql", payload, &resp); err != nil {
		return err
	}
	if len(resp.Errors) > 0 {
		msgs := make([]string, 0, len(resp.Errors))
		for _, e := range resp.Errors {
			msgs = append(msgs, c.redact(e.Message))
		}
		return fmt.Errorf("cloudflare graphql errors: %s", strings.Join(msgs, "; "))
	}
	if out != nil && len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, out); err != nil {
			return fmt.Errorf("unmarshal graphql data: %w", err)
		}
	}
	return nil
}

type DatasetCapability struct {
	Enabled           bool `json:"enabled"`
	MaxDuration       int  `json:"maxDuration"`
	MaxNumberOfFields int  `json:"maxNumberOfFields"`
	NotOlderThan      int  `json:"notOlderThan"`
}

type ZoneCapabilities struct {
	FirewallEventsAdaptive     DatasetCapability `json:"firewallEventsAdaptive"`
	HTTPRequestsAdaptiveGroups DatasetCapability `json:"httpRequestsAdaptiveGroups"`
	HTTPRequests1mGroups       DatasetCapability `json:"httpRequests1mGroups"`
	DNSAnalyticsAdaptiveGroups DatasetCapability `json:"dnsAnalyticsAdaptiveGroups"`
}

// ProbeZoneCapabilities queries Cloudflare's GraphQL settings node so the collector
// knows which datasets are enabled on the zone's plan before scheduling polls.
func (c *Client) ProbeZoneCapabilities(ctx context.Context, zoneID string) (*ZoneCapabilities, error) {
	const q = `query ($zoneTag: String!) {
		viewer {
			zones(filter: { zoneTag: $zoneTag }) {
				settings {
					firewallEventsAdaptive { enabled maxDuration maxNumberOfFields notOlderThan }
					httpRequestsAdaptiveGroups { enabled maxDuration maxNumberOfFields notOlderThan }
					httpRequests1mGroups { enabled maxDuration maxNumberOfFields notOlderThan }
					dnsAnalyticsAdaptiveGroups { enabled maxDuration maxNumberOfFields notOlderThan }
				}
			}
		}
	}`
	var data struct {
		Viewer struct {
			Zones []struct {
				Settings ZoneCapabilities `json:"settings"`
			} `json:"zones"`
		} `json:"viewer"`
	}
	if err := c.GraphQL(ctx, q, map[string]any{"zoneTag": zoneID}, &data); err != nil {
		return nil, err
	}
	if len(data.Viewer.Zones) == 0 {
		return nil, fmt.Errorf("zone %s not returned by graphql settings probe", zoneID)
	}
	caps := data.Viewer.Zones[0].Settings
	return &caps, nil
}

func (c *Client) doJSON(ctx context.Context, method, path, fullURL string, body []byte, out any) error {
	const maxAttempts = 3
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "cloudflare-telemetry/0.2.0")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := c.http.Do(req)
		if err != nil {
			if attempt < maxAttempts && ctx.Err() == nil {
				if sleepErr := sleepWithContext(ctx, jitterDelay(time.Duration(attempt)*time.Second)); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return fmt.Errorf("cloudflare %s %s: %s", method, path, c.redact(err.Error()))
		}
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		if readErr != nil {
			if attempt < maxAttempts && ctx.Err() == nil {
				if sleepErr := sleepWithContext(ctx, jitterDelay(time.Duration(attempt)*time.Second)); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return fmt.Errorf("read cloudflare response %s %s: %w", method, path, readErr)
		}

		if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			if attempt < maxAttempts {
				wait := jitterDelay(retryDelay(resp.Header.Get("Retry-After"), attempt))
				if sleepErr := sleepWithContext(ctx, wait); sleepErr != nil {
					return sleepErr
				}
				continue
			}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			snippet := strings.TrimSpace(c.redact(string(respBody)))
			if len(snippet) > 500 {
				snippet = snippet[:500] + "..."
			}
			return &APIError{
				StatusCode: resp.StatusCode,
				Method:     method,
				Path:       path,
				Body:       snippet,
			}
		}
		if out != nil {
			if err := json.Unmarshal(respBody, out); err != nil {
				return fmt.Errorf("decode cloudflare %s %s: %w", method, path, err)
			}
		}
		return nil
	}
	return fmt.Errorf("cloudflare %s %s: exhausted retries", method, path)
}

func (c *Client) redact(s string) string {
	if c.token == "" {
		return s
	}
	return strings.ReplaceAll(s, c.token, "[REDACTED]")
}

func retryDelay(retryAfter string, attempt int) time.Duration {
	ra := strings.TrimSpace(retryAfter)
	if ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
			if secs > 300 {
				secs = 300
			}
			return time.Duration(secs) * time.Second
		}
		if t, err := http.ParseTime(ra); err == nil {
			d := time.Until(t)
			if d > 0 {
				if d > 5*time.Minute {
					d = 5 * time.Minute
				}
				return d
			}
		}
	}
	return time.Duration(attempt*attempt) * time.Second
}

// jitterDelay applies ±25% jitter to retry delays to prevent thundering herds.
func jitterDelay(base time.Duration) time.Duration {
	if base <= 0 {
		return base
	}
	factor := 0.75 + rand.Float64()*0.5
	return time.Duration(float64(base) * factor)
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
