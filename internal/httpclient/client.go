package httpclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxIdleConnsPerHost    = 16
	DefaultMaxAttempts            = 3
	DefaultBaseDelay              = time.Second
	DefaultMaxInRequestRetryAfter = 15 * time.Second
	DefaultMaxErrorBodyBytes      = 4096
	DefaultMaxResponseBytes       = 10 << 20 // 10 MiB
	maxDrainBytes                 = 64 << 10 // 64 KiB
	maxRetryAfterCap              = 5 * time.Minute
	minSecretLength               = 8
)

var proxyCredsRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@"'<>]+@)`)

// ClientOptions configures a shared outbound HTTP client.
type ClientOptions struct {
	Timeout               time.Duration
	TLSInsecureSkipVerify bool
	MaxIdleConnsPerHost   int
	DisableProxy          bool
}

// NewClient creates an *http.Client cloning http.DefaultTransport with TLS 1.2+,
// proxy handling, connection pooling, and redirect refusal.
func NewClient(opts ClientOptions) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if opts.DisableProxy {
		transport.Proxy = nil
	} else {
		transport.Proxy = http.ProxyFromEnvironment
	}
	maxIdle := opts.MaxIdleConnsPerHost
	if maxIdle <= 0 {
		maxIdle = DefaultMaxIdleConnsPerHost
	}
	transport.MaxIdleConnsPerHost = maxIdle
	transport.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: opts.TLSInsecureSkipVerify,
	}
	return &http.Client{
		Timeout:   opts.Timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// NewLoopbackClient creates a direct loopback HTTP client with Proxy disabled
// so local healthchecks never traverse HTTP_PROXY/HTTPS_PROXY.
func NewLoopbackClient(timeout time.Duration) *http.Client {
	return NewClient(ClientOptions{
		Timeout:      timeout,
		DisableProxy: true,
	})
}

// Redactor scrubs registered secret literals, embedded URL/proxy userinfo, and
// sensitive header values from error strings and response snippets.
type Redactor struct {
	mu      sync.RWMutex
	secrets []string
	seen    map[string]struct{}
}

// NewRedactor constructs a Redactor pre-populated with any provided secrets.
func NewRedactor(secrets ...string) *Redactor {
	r := &Redactor{
		seen: make(map[string]struct{}),
	}
	for _, s := range secrets {
		r.Add(s)
	}
	return r
}

// Add registers a credential literal (length >= 8) and extracts any bare token
// suffix following a "Bearer " or "Splunk " prefix.
func (r *Redactor) Add(secret string) {
	if r == nil {
		return
	}
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return
	}
	candidates := []string{trimmed}
	if bare, ok := extractAuthSuffix(trimmed); ok {
		candidates = append(candidates, bare)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = make(map[string]struct{})
	}
	changed := false
	for _, c := range candidates {
		if len(c) < minSecretLength {
			continue
		}
		if _, exists := r.seen[c]; exists {
			continue
		}
		r.seen[c] = struct{}{}
		r.secrets = append(r.secrets, c)
		changed = true
	}
	if changed {
		sort.Slice(r.secrets, func(i, j int) bool {
			if len(r.secrets[i]) != len(r.secrets[j]) {
				return len(r.secrets[i]) > len(r.secrets[j])
			}
			return r.secrets[i] < r.secrets[j]
		})
	}
}

func extractAuthSuffix(val string) (string, bool) {
	parts := strings.Fields(val)
	if len(parts) != 2 {
		return "", false
	}
	if strings.EqualFold(parts[0], "Bearer") || strings.EqualFold(parts[0], "Splunk") {
		return parts[1], true
	}
	return "", false
}

// IsSensitiveHeaderName reports whether header name should be redacted in
// header-formatting contexts (including X-Scope-OrgID).
func IsSensitiveHeaderName(name string) bool {
	kl := strings.ToLower(strings.TrimSpace(name))
	if kl == "authorization" || kl == "cookie" || kl == "proxy-authorization" || kl == "x-scope-orgid" {
		return true
	}
	return strings.Contains(kl, "token") ||
		strings.Contains(kl, "key") ||
		strings.Contains(kl, "secret") ||
		strings.Contains(kl, "pass") ||
		strings.Contains(kl, "pwd")
}

// IsGlobalSecretHeaderName reports whether header name holds credentials that
// should be collected into the global secret redactor (excludes X-Scope-OrgID).
func IsGlobalSecretHeaderName(name string) bool {
	if strings.EqualFold(strings.TrimSpace(name), "x-scope-orgid") {
		return false
	}
	return IsSensitiveHeaderName(name)
}

// RedactString replaces embedded URL/proxy credentials and all registered
// secret literals in s with "[REDACTED]". Safe to call on a nil Redactor.
func (r *Redactor) RedactString(s string) string {
	if s == "" {
		return ""
	}
	out := proxyCredsRe.ReplaceAllString(s, "${1}[REDACTED]@")
	if r == nil {
		return out
	}
	r.mu.RLock()
	secrets := append([]string(nil), r.secrets...)
	r.mu.RUnlock()
	for _, sec := range secrets {
		out = strings.ReplaceAll(out, sec, "[REDACTED]")
	}
	return out
}

// SanitizeEndpoint strips userinfo, query parameters, and fragments from a URL
// and applies registered literal redaction.
func (r *Redactor) SanitizeEndpoint(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	return r.RedactString(u.String())
}

// RedactHeaders scrubs sensitive header values (including Cookie,
// Proxy-Authorization, and X-Scope-OrgID) from s.
func (r *Redactor) RedactHeaders(s string, headers map[string]string) string {
	if s == "" || len(headers) == 0 {
		return s
	}
	var vals []string
	seen := make(map[string]struct{})
	for k, v := range headers {
		if !IsSensitiveHeaderName(k) {
			continue
		}
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			vals = append(vals, trimmed)
		}
		if bare, ok := extractAuthSuffix(trimmed); ok && len(bare) >= minSecretLength {
			if _, ok := seen[bare]; !ok {
				seen[bare] = struct{}{}
				vals = append(vals, bare)
			}
		}
	}
	sort.Slice(vals, func(i, j int) bool {
		if len(vals[i]) != len(vals[j]) {
			return len(vals[i]) > len(vals[j])
		}
		return vals[i] < vals[j]
	})
	out := s
	for _, v := range vals {
		out = strings.ReplaceAll(out, v, "[REDACTED]")
	}
	return out
}

// SanitizeError formats an error with endpoint credentials stripped, sensitive
// request headers redacted, and registered secrets / proxy userinfo scrubbed.
func (r *Redactor) SanitizeError(err error, endpoint string, headers map[string]string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if endpoint != "" {
		safe := r.SanitizeEndpoint(endpoint)
		if safe != "" && endpoint != safe {
			msg = strings.ReplaceAll(msg, endpoint, safe)
		}
		if u, parseErr := url.Parse(endpoint); parseErr == nil {
			if redactedURL := u.Redacted(); redactedURL != endpoint && redactedURL != safe {
				msg = strings.ReplaceAll(msg, redactedURL, safe)
			}
		}
	}
	msg = r.RedactHeaders(msg, headers)
	msg = r.RedactString(msg)
	return msg
}

// RetryConfig configures bounded retry and error truncation behavior for Do.
type RetryConfig struct {
	MaxAttempts            int
	BaseDelay              time.Duration
	MaxInRequestRetryAfter time.Duration
	MaxErrorBodyBytes      int
	MaxResponseBytes       int64
}

func (c RetryConfig) withDefaults() RetryConfig {
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = DefaultMaxAttempts
	}
	if c.BaseDelay <= 0 {
		c.BaseDelay = DefaultBaseDelay
	}
	if c.MaxInRequestRetryAfter <= 0 {
		c.MaxInRequestRetryAfter = DefaultMaxInRequestRetryAfter
	}
	if c.MaxErrorBodyBytes <= 0 {
		c.MaxErrorBodyBytes = DefaultMaxErrorBodyBytes
	}
	if c.MaxResponseBytes <= 0 {
		c.MaxResponseBytes = DefaultMaxResponseBytes
	}
	return c
}

// RateLimitError is returned when an upstream responds with HTTP 429 or a
// Retry-After duration exceeding MaxInRequestRetryAfter or the remaining
// context deadline, delegating longer waits to the caller's scheduler.
type RateLimitError struct {
	StatusCode  int
	RetryAfter  time.Duration
	RespHeaders http.Header
	Body        string
}

func (e *RateLimitError) Error() string {
	if e.RetryAfter > 0 {
		if e.Body != "" {
			return fmt.Sprintf("upstream rate limited (HTTP %d, retry after %s): %s", e.StatusCode, e.RetryAfter, e.Body)
		}
		return fmt.Sprintf("upstream rate limited (HTTP %d, retry after %s)", e.StatusCode, e.RetryAfter)
	}
	if e.Body != "" {
		return fmt.Sprintf("upstream rate limited (HTTP %d): %s", e.StatusCode, e.Body)
	}
	return fmt.Sprintf("upstream rate limited (HTTP %d)", e.StatusCode)
}

// HTTPError represents a non-2xx HTTP response after retries are exhausted or
// on a non-retryable status code.
type HTTPError struct {
	StatusCode  int
	Method      string
	Endpoint    string
	RespHeaders http.Header
	Body        string
}

func (e *HTTPError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("%s %s failed (HTTP %d): %s", e.Method, e.Endpoint, e.StatusCode, e.Body)
	}
	return fmt.Sprintf("%s %s failed (HTTP %d)", e.Method, e.Endpoint, e.StatusCode)
}

// ParseRetryAfter parses an HTTP Retry-After header (delta-seconds or HTTP-date),
// capping positive durations at 5 minutes.
func ParseRetryAfter(val string, now time.Time) time.Duration {
	ra := strings.TrimSpace(val)
	if ra == "" {
		return 0
	}
	if secs, err := strconv.Atoi(ra); err == nil {
		if secs <= 0 {
			return 0
		}
		const maxRetryAfterSecs = int(maxRetryAfterCap / time.Second)
		if secs >= maxRetryAfterSecs {
			return maxRetryAfterCap
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(ra); err == nil {
		if t.After(now.Add(maxRetryAfterCap)) {
			return maxRetryAfterCap
		}
		d := t.Sub(now)
		if d <= 0 {
			return 0
		}
		if d > maxRetryAfterCap {
			return maxRetryAfterCap
		}
		return d
	}
	return 0
}

// Do executes an HTTP request with bounded retries on live-context transport/read
// errors and HTTP 408/429/5xx responses, enforcing Retry-After caps, connection
// drain for reuse, and redacted error snippets.
func Do(
	ctx context.Context,
	client *http.Client,
	reqBuilder func(context.Context) (*http.Request, error),
	retryCfg RetryConfig,
	redactor *Redactor,
) ([]byte, http.Header, int, error) {
	cfg := retryCfg.withDefaults()
	if client == nil {
		return nil, nil, 0, errors.New("httpclient: nil client")
	}
	if reqBuilder == nil {
		return nil, nil, 0, errors.New("httpclient: nil request builder")
	}

	var lastErr error
	for attempt := 1; attempt <= cfg.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, attempt - 1, err
		}

		req, err := reqBuilder(ctx)
		if err != nil {
			return nil, nil, attempt, errors.New(redactor.SanitizeError(err, "", nil))
		}
		rawEndpoint := ""
		if req.URL != nil {
			rawEndpoint = req.URL.String()
		}
		safeEndpoint := redactor.SanitizeEndpoint(rawEndpoint)
		reqHeaders := flattenHeaders(req.Header)

		resp, err := client.Do(req)
		if err != nil {
			if attempt < cfg.MaxAttempts && ctx.Err() == nil {
				wait := jitterDelay(time.Duration(attempt) * cfg.BaseDelay)
				if !canWaitWithinDeadline(ctx, wait) {
					return nil, nil, attempt, fmt.Errorf("%s %s: %s", req.Method, safeEndpoint, redactor.SanitizeError(err, rawEndpoint, reqHeaders))
				}
				if sleepErr := sleepWithContext(ctx, wait); sleepErr != nil {
					return nil, nil, attempt, sleepErr
				}
				continue
			}
			if ctx.Err() != nil {
				return nil, nil, attempt, fmt.Errorf("%s %s: %w", req.Method, safeEndpoint, ctx.Err())
			}
			return nil, nil, attempt, fmt.Errorf("%s %s: %s", req.Method, safeEndpoint, redactor.SanitizeError(err, rawEndpoint, reqHeaders))
		}

		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxResponseBytes))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBytes))
		_ = resp.Body.Close()

		if readErr != nil {
			if attempt < cfg.MaxAttempts && ctx.Err() == nil {
				wait := jitterDelay(time.Duration(attempt) * cfg.BaseDelay)
				if !canWaitWithinDeadline(ctx, wait) {
					return nil, resp.Header.Clone(), attempt, fmt.Errorf("read %s %s: %s", req.Method, safeEndpoint, redactor.SanitizeError(readErr, rawEndpoint, reqHeaders))
				}
				if sleepErr := sleepWithContext(ctx, wait); sleepErr != nil {
					return nil, resp.Header.Clone(), attempt, sleepErr
				}
				continue
			}
			if ctx.Err() != nil {
				return nil, resp.Header.Clone(), attempt, fmt.Errorf("read %s %s: %w", req.Method, safeEndpoint, ctx.Err())
			}
			return nil, resp.Header.Clone(), attempt, fmt.Errorf("read %s %s: %s", req.Method, safeEndpoint, redactor.SanitizeError(readErr, rawEndpoint, reqHeaders))
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return respBody, resp.Header.Clone(), attempt, nil
		}

		snippet := truncateAndRedactBody(respBody, cfg.MaxErrorBodyBytes, redactor, reqHeaders)
		clonedHeaders := resp.Header.Clone()

		if isRetryableStatus(resp.StatusCode) {
			ra := ParseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
			if ra > 0 {
				if ra > cfg.MaxInRequestRetryAfter || !canWaitWithinDeadline(ctx, ra) {
					return nil, clonedHeaders, attempt, &RateLimitError{
						StatusCode:  resp.StatusCode,
						RetryAfter:  ra,
						RespHeaders: clonedHeaders,
						Body:        snippet,
					}
				}
			}

			if attempt < cfg.MaxAttempts {
				var wait time.Duration
				if ra > 0 {
					wait = jitterDelay(ra)
					if wait > cfg.MaxInRequestRetryAfter {
						wait = cfg.MaxInRequestRetryAfter
					}
				} else {
					wait = jitterDelay(time.Duration(attempt*attempt) * cfg.BaseDelay)
				}
				if !canWaitWithinDeadline(ctx, wait) {
					if resp.StatusCode == http.StatusTooManyRequests {
						return nil, clonedHeaders, attempt, &RateLimitError{
							StatusCode:  resp.StatusCode,
							RetryAfter:  ra,
							RespHeaders: clonedHeaders,
							Body:        snippet,
						}
					}
					return nil, clonedHeaders, attempt, &HTTPError{
						StatusCode:  resp.StatusCode,
						Method:      req.Method,
						Endpoint:    safeEndpoint,
						RespHeaders: clonedHeaders,
						Body:        snippet,
					}
				}
				if sleepErr := sleepWithContext(ctx, wait); sleepErr != nil {
					return nil, clonedHeaders, attempt, sleepErr
				}
				continue
			}

			if resp.StatusCode == http.StatusTooManyRequests {
				return nil, clonedHeaders, attempt, &RateLimitError{
					StatusCode:  resp.StatusCode,
					RetryAfter:  ra,
					RespHeaders: clonedHeaders,
					Body:        snippet,
				}
			}
		}

		lastErr = &HTTPError{
			StatusCode:  resp.StatusCode,
			Method:      req.Method,
			Endpoint:    safeEndpoint,
			RespHeaders: clonedHeaders,
			Body:        snippet,
		}
		return nil, clonedHeaders, attempt, lastErr
	}

	return nil, nil, cfg.MaxAttempts, lastErr
}

func isRetryableStatus(code int) bool {
	return code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || (code >= 500 && code <= 599)
}

func flattenHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) > 0 {
			out[k] = strings.Join(vals, ", ")
		}
	}
	return out
}

func truncateAndRedactBody(body []byte, maxBytes int, redactor *Redactor, headers map[string]string) string {
	if len(body) == 0 {
		return ""
	}
	truncated := false
	raw := body
	if maxBytes > 0 && len(raw) > maxBytes {
		raw = raw[:maxBytes]
		truncated = true
	}
	s := strings.TrimSpace(string(raw))
	s = redactor.RedactHeaders(s, headers)
	s = redactor.RedactString(s)
	if truncated {
		s += "..."
	}
	return s
}

func canWaitWithinDeadline(ctx context.Context, wait time.Duration) bool {
	deadline, ok := ctx.Deadline()
	if !ok {
		return true
	}
	return time.Until(deadline) > wait
}

func jitterDelay(base time.Duration) time.Duration {
	if base <= 0 {
		return base
	}
	factor := 0.75 + rand.Float64()*0.5
	return time.Duration(float64(base) * factor)
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
