package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/httpclient"
)

func TestDiscoverZones(t *testing.T) {
	t.Parallel()
	const token = "cf-discover-token"
	var gotUA string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		if r.Method != http.MethodGet || r.URL.Path != "/zones" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.URL.Query().Get("status") != "active" || r.URL.Query().Get("per_page") != "50" {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Errorf("Authorization header = %q, want Bearer %s", got, token)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result": []map[string]any{
				{"id": "z1", "name": "example.com", "plan": map[string]any{"name": "Free Website"}},
				{"id": "z2", "name": "pro.example.com", "plan": map[string]any{"name": "Pro Website"}},
			},
		})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, token, 5*time.Second)
	c.SetVersion("v0.3.0")
	zones, err := c.DiscoverZones(context.Background())
	if err != nil {
		t.Fatalf("DiscoverZones: %v", err)
	}
	if gotUA != "cloudflare-telemetry/v0.3.0" {
		t.Errorf("User-Agent = %q, want cloudflare-telemetry/v0.3.0", gotUA)
	}
	if len(zones) != 2 {
		t.Fatalf("expected 2 zones, got %d", len(zones))
	}
	if zones[0].ID != "z1" || zones[0].Name != "example.com" || zones[0].Plan.Name != "Free Website" {
		t.Errorf("unexpected zone[0]: %+v", zones[0])
	}
	if zones[1].ID != "z2" || zones[1].Name != "pro.example.com" || zones[1].Plan.Name != "Pro Website" {
		t.Errorf("unexpected zone[1]: %+v", zones[1])
	}
}

func TestDiscoverZonesSuccessFalse(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": false,
			"errors":  []map[string]any{{"code": 1000, "message": "not allowed"}},
		})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "tok", 5*time.Second)
	if _, err := c.DiscoverZones(context.Background()); err == nil || !strings.Contains(err.Error(), "success=false") {
		t.Fatalf("expected success=false error, got %v", err)
	}
}

func TestProbeZoneCapabilities(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/graphql" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		var req graphQLRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if req.Variables["zoneTag"] != "zone-abc" {
			t.Errorf("zoneTag = %v, want zone-abc", req.Variables["zoneTag"])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"viewer": map[string]any{
					"zones": []map[string]any{
						{
							"settings": map[string]any{
								"firewallEventsAdaptive":     map[string]any{"enabled": true, "maxDuration": 86400, "maxNumberOfFields": 30, "notOlderThan": 86400},
								"httpRequestsAdaptiveGroups": map[string]any{"enabled": true, "maxDuration": 86400, "maxNumberOfFields": 10, "notOlderThan": 86400},
								"httpRequests1mGroups":       map[string]any{"enabled": false, "maxDuration": 0, "maxNumberOfFields": 0, "notOlderThan": 0},
								"dnsAnalyticsAdaptiveGroups": map[string]any{"enabled": true, "maxDuration": 604800, "maxNumberOfFields": 15, "notOlderThan": 604800},
							},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "tok", 5*time.Second)
	caps, err := c.ProbeZoneCapabilities(context.Background(), "zone-abc")
	if err != nil {
		t.Fatalf("ProbeZoneCapabilities: %v", err)
	}
	if !caps.FirewallEventsAdaptive.Enabled || caps.FirewallEventsAdaptive.MaxDuration != 86400 {
		t.Errorf("unexpected FirewallEventsAdaptive: %+v", caps.FirewallEventsAdaptive)
	}
	if !caps.HTTPRequestsAdaptiveGroups.Enabled {
		t.Errorf("expected HTTPRequestsAdaptiveGroups enabled")
	}
	if caps.HTTPRequests1mGroups.Enabled {
		t.Errorf("expected HTTPRequests1mGroups disabled")
	}
	if !caps.DNSAnalyticsAdaptiveGroups.Enabled || caps.DNSAnalyticsAdaptiveGroups.NotOlderThan != 604800 {
		t.Errorf("unexpected DNSAnalyticsAdaptiveGroups: %+v", caps.DNSAnalyticsAdaptiveGroups)
	}
}

func TestGraphQLErrorAggregationAndTypedError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": nil,
			"errors": []map[string]any{
				{"message": "field foo not found"},
				{"message": "zone not authorized", "extensions": map[string]any{"code": "authz"}},
			},
		})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "tok", 5*time.Second)
	err := c.GraphQL(context.Background(), "{ viewer { zones { id } } }", nil, nil)
	if err == nil {
		t.Fatal("expected GraphQL error, got nil")
	}
	want := "cloudflare graphql errors: field foo not found; zone not authorized"
	if err.Error() != want {
		t.Fatalf("err = %q, want %q", err.Error(), want)
	}
	var gqlErr *GraphQLResponseError
	if !errors.As(err, &gqlErr) {
		t.Fatalf("expected *GraphQLResponseError, got %T", err)
	}
	if !IsAuthOrPlanError(err) {
		t.Errorf("expected IsAuthOrPlanError=true for GraphQL authz error")
	}
}

func TestRetryOnHTTP429RetryAfter(t *testing.T) {
	t.Parallel()
	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result":  []map[string]any{{"id": "z1", "name": "example.com"}},
		})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "tok", 10*time.Second)
	zones, err := c.DiscoverZones(context.Background())
	if err != nil {
		t.Fatalf("DiscoverZones after 429 retry: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts, got %d", attempts.Load())
	}
	if len(zones) != 1 || zones[0].ID != "z1" {
		t.Fatalf("unexpected zones: %+v", zones)
	}
}

func TestLongRetryAfterReturnsRateLimitError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "90")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("quota exceeded"))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "tok", 5*time.Second)
	_, err := c.DiscoverZones(context.Background())
	var rlErr *httpclient.RateLimitError
	if !errors.As(err, &rlErr) {
		t.Fatalf("expected *httpclient.RateLimitError, got %T: %v", err, err)
	}
	if rlErr.RetryAfter != 90*time.Second {
		t.Errorf("RetryAfter = %v, want 90s", rlErr.RetryAfter)
	}
}

func TestRetryOnHTTP500(t *testing.T) {
	t.Parallel()
	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("internal server error"))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result":  []map[string]any{{"id": "z1", "name": "example.com"}},
		})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "tok", 10*time.Second)
	zones, err := c.DiscoverZones(context.Background())
	if err != nil {
		t.Fatalf("DiscoverZones after 500 retry: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts, got %d", attempts.Load())
	}
	if len(zones) != 1 || zones[0].ID != "z1" {
		t.Fatalf("unexpected zones: %+v", zones)
	}
}

func TestIsAuthOrPlanErrorAndPermissionHints(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"401", &APIError{StatusCode: http.StatusUnauthorized, Method: "GET", Path: "/zones"}, true},
		{"403", &APIError{StatusCode: http.StatusForbidden, Method: "POST", Path: "/graphql"}, true},
		{"wrapped 403", fmt.Errorf("probe failed: %w", &APIError{StatusCode: http.StatusForbidden}), true},
		{"gql ext authz", &GraphQLResponseError{Errors: []GraphQLError{{Message: "denied", Extensions: map[string]any{"code": "authz"}}}}, true},
		{"gql ext forbidden", &GraphQLResponseError{Errors: []GraphQLError{{Message: "denied", Extensions: map[string]any{"code": "FORBIDDEN"}}}}, true},
		{"gql msg permission", &GraphQLResponseError{Errors: []GraphQLError{{Message: "user does not have permission to access this zone"}}}, true},
		{"gql msg plan", &GraphQLResponseError{Errors: []GraphQLError{{Message: "dataset not available on your plan"}}}, true},
		{"gql other", &GraphQLResponseError{Errors: []GraphQLError{{Message: "syntax error"}}}, false},
		{"500", &APIError{StatusCode: http.StatusInternalServerError, Method: "GET", Path: "/zones"}, false},
		{"429", &APIError{StatusCode: http.StatusTooManyRequests, Method: "GET", Path: "/zones"}, false},
		{"plain error", errors.New("boom"), false},
		{"nil", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsAuthOrPlanError(tc.err); got != tc.want {
				t.Errorf("IsAuthOrPlanError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}

	if got := RequiredPermissionHint("firewall_events"); got != "Zone -> Analytics -> Read" {
		t.Errorf("hint firewall_events = %q", got)
	}
	if got := RequiredPermissionHint("tunnel_status"); got != "Account -> Cloudflare One Connector: cloudflared -> Read" {
		t.Errorf("hint tunnel_status = %q", got)
	}
	if got := RequiredPermissionHint("access_requests"); got != "Account -> Access: Audit Logs -> Read" {
		t.Errorf("hint access_requests = %q", got)
	}
	if got := RequiredPermissionHint("audit_logs"); got != "Account -> Audit Logs -> Read" {
		t.Errorf("hint audit_logs = %q", got)
	}
}

func TestTokenNeverLeakedInErrorsAndCFRayCaptured(t *testing.T) {
	t.Parallel()
	const secretToken = "cf-super-secret-bearer-token-987654321"
	const extraSecret = "other-shared-secret-value-12345"

	t.Run("http 401 with cf-ray", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("CF-Ray", "8f12ab34cd56ef78-IAD")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error ` + extraSecret + `"}]}`))
		}))
		defer srv.Close()

		c := NewClient(srv.URL, secretToken, 5*time.Second)
		c.SetRedactor(httpclient.NewRedactor(extraSecret))
		_, err := c.DiscoverZones(context.Background())
		if err == nil {
			t.Fatal("expected error")
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.CFRay != "8f12ab34cd56ef78-IAD" {
			t.Fatalf("expected APIError with CF-Ray, got %v", err)
		}
		if !IsAuthOrPlanError(err) {
			t.Errorf("expected IsAuthOrPlanError=true, got false for %v", err)
		}
		if strings.Contains(err.Error(), secretToken) || strings.Contains(err.Error(), extraSecret) {
			t.Fatalf("secret leaked in 401 error: %s", err.Error())
		}
	})

	t.Run("http 403", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":9109,"message":"Forbidden"}]}`))
		}))
		defer srv.Close()

		c := NewClient(srv.URL, secretToken, 5*time.Second)
		err := c.GraphQL(context.Background(), "{ viewer { zones { id } } }", nil, nil)
		if err == nil {
			t.Fatal("expected error")
		}
		if !IsAuthOrPlanError(err) {
			t.Errorf("expected IsAuthOrPlanError=true, got false for %v", err)
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("secret token leaked in 403 error: %s", err.Error())
		}
	})

	t.Run("http 500 exhausted", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) == 1 {
				cancel()
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("upstream exploded"))
		}))
		defer srv.Close()

		c := NewClient(srv.URL, secretToken, 5*time.Second)
		_, err := c.DiscoverZones(ctx)
		if err == nil {
			t.Fatal("expected error")
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("secret token leaked in 500/canceled error: %s", err.Error())
		}
	})

	t.Run("invalid json decode", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("not-json"))
		}))
		defer srv.Close()

		c := NewClient(srv.URL, secretToken, 5*time.Second)
		_, err := c.DiscoverZones(context.Background())
		if err == nil {
			t.Fatal("expected decode error")
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("secret token leaked in decode error: %s", err.Error())
		}
	})

	t.Run("graphql errors", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"errors": []map[string]any{{"message": "query error " + secretToken}},
			})
		}))
		defer srv.Close()

		c := NewClient(srv.URL, secretToken, 5*time.Second)
		err := c.GraphQL(context.Background(), "{ viewer { zones { id } } }", nil, nil)
		if err == nil {
			t.Fatal("expected graphql error")
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("secret token leaked in graphql error: %s", err.Error())
		}
	})
}
