package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/httpclient"
)

// Client is a stateless, proxy-aware Cloudflare v4 REST + GraphQL API client.
// It delegates transport, retry, and redaction to internal/httpclient.
type Client struct {
	baseURL string
	token   string
	http    *http.Client

	mu       sync.RWMutex
	version  string
	redactor *httpclient.Redactor
}

// APIError represents a non-2xx HTTP response from Cloudflare.
type APIError struct {
	StatusCode int
	Method     string
	Path       string
	CFRay      string
	Body       string
}

func (e *APIError) Error() string {
	if e.CFRay != "" {
		return fmt.Sprintf("cloudflare %s %s failed (HTTP %d, cf-ray=%s): %s", e.Method, e.Path, e.StatusCode, e.CFRay, e.Body)
	}
	return fmt.Sprintf("cloudflare %s %s failed (HTTP %d): %s", e.Method, e.Path, e.StatusCode, e.Body)
}

// GraphQLError represents a single error entry returned in a GraphQL payload.
type GraphQLError struct {
	Message    string         `json:"message"`
	Path       []any          `json:"path,omitempty"`
	Extensions map[string]any `json:"extensions,omitempty"`
}

// GraphQLResponseError wraps one or more GraphQL-level errors returned with HTTP 200.
type GraphQLResponseError struct {
	Errors []GraphQLError
}

func (e *GraphQLResponseError) Error() string {
	msgs := make([]string, 0, len(e.Errors))
	for _, ge := range e.Errors {
		msgs = append(msgs, ge.Message)
	}
	return fmt.Sprintf("cloudflare graphql errors: %s", strings.Join(msgs, "; "))
}

// IsAuthOrPlanError returns true for HTTP 401/403 API responses or GraphQL
// authorization/plan errors indicating missing token permissions or plan limits.
func IsAuthOrPlanError(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden
	}
	var gqlErr *GraphQLResponseError
	if errors.As(err, &gqlErr) {
		for _, ge := range gqlErr.Errors {
			if code, ok := ge.Extensions["code"].(string); ok {
				switch strings.ToLower(strings.TrimSpace(code)) {
				case "authz", "forbidden", "unauthorized", "unauthenticated":
					return true
				}
			}
			msg := strings.ToLower(ge.Message)
			if strings.Contains(msg, "not authorized") ||
				strings.Contains(msg, "does not have permission") ||
				strings.Contains(msg, "not available on your plan") {
				return true
			}
		}
	}
	return false
}

// RequiredPermissionHint maps a source name to the exact minimal Cloudflare API
// token permission documented in README.md.
func RequiredPermissionHint(source string) string {
	switch source {
	case "firewall_events", "http_groups", "dns_analytics", "http_1m":
		return "Zone -> Analytics -> Read"
	case "audit_logs":
		return "Account -> Audit Logs -> Read"
	case "access_requests":
		return "Account -> Access: Audit Logs -> Read"
	case "tunnel_status":
		return "Account -> Cloudflare One Connector: cloudflared -> Read"
	case "zones":
		return "Zone -> Zone -> Read"
	default:
		return ""
	}
}

// NewClient creates a stateless Cloudflare client using the shared HTTP transport.
func NewClient(baseURL, token string, timeout time.Duration) *Client {
	if baseURL == "" {
		baseURL = "https://api.cloudflare.com/client/v4"
	}
	return &Client{
		baseURL:  strings.TrimRight(baseURL, "/"),
		token:    token,
		http:     httpclient.NewClient(httpclient.ClientOptions{Timeout: timeout}),
		version:  "dev",
		redactor: httpclient.NewRedactor(token),
	}
}

// SetVersion configures the build version sent in the User-Agent header.
func (c *Client) SetVersion(version string) {
	v := strings.TrimSpace(version)
	if v == "" {
		return
	}
	c.mu.Lock()
	c.version = v
	c.mu.Unlock()
}

// SetRedactor attaches a shared credential redactor and registers the client's bearer token.
func (c *Client) SetRedactor(r *httpclient.Redactor) {
	if r == nil {
		return
	}
	r.Add(c.token)
	c.mu.Lock()
	c.redactor = r
	c.mu.Unlock()
}

func (c *Client) userAgent() string {
	c.mu.RLock()
	v := c.version
	c.mu.RUnlock()
	if v == "" {
		v = "dev"
	}
	return "cloudflare-telemetry/" + v
}

func (c *Client) currentRedactor() *httpclient.Redactor {
	c.mu.RLock()
	r := c.redactor
	c.mu.RUnlock()
	return r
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
		redactor := c.currentRedactor()
		sanitized := make([]GraphQLError, len(resp.Errors))
		for i, ge := range resp.Errors {
			ge.Message = redactor.RedactString(ge.Message)
			sanitized[i] = ge
		}
		return &GraphQLResponseError{Errors: sanitized}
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
	ua := c.userAgent()
	redactor := c.currentRedactor()

	respBody, _, _, err := httpclient.Do(ctx, c.http, func(reqCtx context.Context) (*http.Request, error) {
		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(body)
		}
		req, reqErr := http.NewRequestWithContext(reqCtx, method, fullURL, bodyReader)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", ua)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	}, httpclient.RetryConfig{}, redactor)
	if err != nil {
		var rlErr *httpclient.RateLimitError
		if errors.As(err, &rlErr) {
			return rlErr
		}
		var httpErr *httpclient.HTTPError
		if errors.As(err, &httpErr) {
			return &APIError{
				StatusCode: httpErr.StatusCode,
				Method:     method,
				Path:       path,
				CFRay:      httpErr.RespHeaders.Get("CF-Ray"),
				Body:       httpErr.Body,
			}
		}
		return fmt.Errorf("cloudflare %s %s: %w", method, path, err)
	}

	if out != nil {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("decode cloudflare %s %s: %w", method, path, err)
		}
	}
	return nil
}
