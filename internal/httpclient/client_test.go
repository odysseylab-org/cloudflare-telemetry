package httpclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewClientDefaultsAndRedirects(t *testing.T) {
	t.Parallel()

	c := NewClient(ClientOptions{Timeout: 5 * time.Second})
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", c.Transport)
	}
	if tr.MaxIdleConnsPerHost != DefaultMaxIdleConnsPerHost {
		t.Errorf("MaxIdleConnsPerHost = %d, want %d", tr.MaxIdleConnsPerHost, DefaultMaxIdleConnsPerHost)
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("TLS MinVersion = %v, want TLS 1.2", tr.TLSClientConfig)
	}
	if tr.TLSClientConfig.InsecureSkipVerify {
		t.Errorf("InsecureSkipVerify should default to false")
	}
	if tr.Proxy == nil {
		t.Errorf("Proxy should default to http.ProxyFromEnvironment")
	}

	// Custom options.
	custom := NewClient(ClientOptions{
		Timeout:               2 * time.Second,
		TLSInsecureSkipVerify: true,
		MaxIdleConnsPerHost:   32,
	})
	ctr := custom.Transport.(*http.Transport)
	if ctr.MaxIdleConnsPerHost != 32 || !ctr.TLSClientConfig.InsecureSkipVerify {
		t.Errorf("custom options not applied: maxIdle=%d insecure=%v", ctr.MaxIdleConnsPerHost, ctr.TLSClientConfig.InsecureSkipVerify)
	}

	// Redirect refusal.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer srv.Close()

	resp, err := c.Get(srv.URL + "/start")
	if err != nil {
		t.Fatalf("GET redirect: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("StatusCode = %d, want 302 (redirect refused)", resp.StatusCode)
	}
}

func TestNewLoopbackClientBypassesProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c := NewLoopbackClient(2 * time.Second)
	tr := c.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("loopback client should have Proxy == nil")
	}
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatalf("loopback GET failed with HTTP_PROXY set: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

func TestRedactorAndSanitization(t *testing.T) {
	t.Parallel()

	r := NewRedactor(
		"short", // < 8 chars: must be ignored
		"Bearer super-secret-bearer-token-1234",
		"Splunk splunk-hec-secret-5678",
		"raw-secret-literal-9999",
	)

	// Minimum-length guard: short token must not be redacted globally.
	if got := r.RedactString("short path with raw-secret-literal-9999"); got != "short path with [REDACTED]" {
		t.Errorf("RedactString = %q", got)
	}
	// Bearer/Splunk suffix extraction.
	if got := r.RedactString("leak super-secret-bearer-token-1234 and splunk-hec-secret-5678"); strings.Contains(got, "super-secret") || strings.Contains(got, "splunk-hec") {
		t.Errorf("bare token suffix leaked: %q", got)
	}
	// Proxy userinfo scrubbing (works on nil Redactor too).
	var nilRedactor *Redactor
	proxyErr := "proxyconnect tcp: http://alice:topsecret@squid.local:3128 refused"
	if got := nilRedactor.RedactString(proxyErr); strings.Contains(got, "alice") || strings.Contains(got, "topsecret") || !strings.Contains(got, "http://[REDACTED]@squid.local:3128") {
		t.Errorf("proxy userinfo scrub failed: %q", got)
	}

	// SanitizeEndpoint strips userinfo, query, and fragment.
	ep := "https://user:pass@siem.example.com/ingest?token=abc123#frag"
	if got := r.SanitizeEndpoint(ep); got != "https://siem.example.com/ingest" {
		t.Errorf("SanitizeEndpoint = %q, want https://siem.example.com/ingest", got)
	}
	if got := r.SanitizeEndpoint("://bad url"); got != "<invalid-url>" {
		t.Errorf("SanitizeEndpoint invalid = %q", got)
	}

	// Header redaction covers Cookie, Proxy-Authorization, X-Scope-OrgID, etc.
	headers := map[string]string{
		"Authorization":       "Bearer hdr-token-12345678",
		"Cookie":              "session=cookie-secret-val",
		"Proxy-Authorization": "Basic cHJveHk6c2VjcmV0",
		"X-Scope-OrgID":       "tenant-acme",
		"X-Custom-Pass":       "mypassword123",
		"X-Api-Key":           "apikey-value-9999",
		"Content-Type":        "application/json",
	}
	rawMsg := "failed Bearer hdr-token-12345678 hdr-token-12345678 session=cookie-secret-val Basic cHJveHk6c2VjcmV0 tenant-acme mypassword123 apikey-value-9999 application/json"
	scrubbed := r.RedactHeaders(rawMsg, headers)
	for _, secret := range []string{"hdr-token-12345678", "cookie-secret-val", "cHJveHk6c2VjcmV0", "tenant-acme", "mypassword123", "apikey-value-9999"} {
		if strings.Contains(scrubbed, secret) {
			t.Errorf("RedactHeaders leaked %q in %q", secret, scrubbed)
		}
	}
	if !strings.Contains(scrubbed, "application/json") {
		t.Errorf("RedactHeaders should not scrub Content-Type: %q", scrubbed)
	}

	// X-Scope-OrgID is sensitive in header contexts, NOT a global secret header.
	if !IsSensitiveHeaderName("X-Scope-OrgID") {
		t.Errorf("X-Scope-OrgID should be sensitive header")
	}
	if IsGlobalSecretHeaderName("X-Scope-OrgID") {
		t.Errorf("X-Scope-OrgID must be excluded from global secret headers")
	}
	if !IsGlobalSecretHeaderName("Proxy-Authorization") || !IsGlobalSecretHeaderName("Cookie") || !IsGlobalSecretHeaderName("X-Auth-Pwd") {
		t.Errorf("expected Proxy-Authorization, Cookie, X-Auth-Pwd to be global secret headers")
	}

	// SanitizeError combines endpoint stripping, header redaction, and secret scrubbing.
	errStr := r.SanitizeError(fmt.Errorf("POST %s failed with tenant-acme and raw-secret-literal-9999", ep), ep, headers)
	for _, secret := range []string{"user:pass", "token=abc123", "tenant-acme", "raw-secret-literal-9999"} {
		if strings.Contains(errStr, secret) {
			t.Errorf("SanitizeError leaked %q in %q", secret, errStr)
		}
	}

	// SanitizeError strips query/fragment when *url.Error has already masked password with xxxxx.
	parsedEP, err := url.Parse(ep)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	urlErr := &url.Error{Op: "Post", URL: parsedEP.Redacted(), Err: errors.New("dial tcp: refused")}
	sanitizedURLErr := r.SanitizeError(urlErr, ep, nil)
	if !strings.Contains(sanitizedURLErr, "https://siem.example.com/ingest") {
		t.Errorf("expected sanitized endpoint in %q", sanitizedURLErr)
	}
	for _, leaked := range []string{"user", "xxxxx", "pass", "token=abc123", "#frag"} {
		if strings.Contains(sanitizedURLErr, leaked) {
			t.Errorf("SanitizeError leaked %q in *url.Error message: %q", leaked, sanitizedURLErr)
		}
	}
}

func TestDoRetryBodyReadAndErrorTruncation(t *testing.T) {
	t.Parallel()

	t.Run("retries truncated body read error", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				// Advertise larger Content-Length and hijack-close to trigger unexpected EOF on ReadAll.
				w.Header().Set("Content-Length", "1000")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("partial"))
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
					}
				}
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		c := NewLoopbackClient(5 * time.Second)
		body, _, attempts, err := Do(context.Background(), c, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		}, RetryConfig{MaxAttempts: 3, BaseDelay: 10 * time.Millisecond}, nil)
		if err != nil {
			t.Fatalf("Do() error = %v", err)
		}
		if attempts != 2 {
			t.Errorf("attempts = %d, want 2", attempts)
		}
		if string(body) != `{"ok":true}` {
			t.Errorf("body = %q", string(body))
		}
	})

	t.Run("truncates and redacts error bodies to 4 KiB", func(t *testing.T) {
		t.Parallel()
		secret := "cf-secret-token-abcdef123456"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("CF-Ray", "abc123-IAD")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("leak=" + secret + " " + strings.Repeat("x", 8192)))
		}))
		defer srv.Close()

		c := NewLoopbackClient(5 * time.Second)
		r := NewRedactor(secret)
		_, headers, attempts, err := Do(context.Background(), c, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api", nil)
		}, RetryConfig{MaxAttempts: 3, BaseDelay: 10 * time.Millisecond}, r)
		if err == nil {
			t.Fatal("expected HTTPError")
		}
		if attempts != 1 {
			t.Errorf("attempts = %d, want 1 (400 is non-retryable)", attempts)
		}
		if headers.Get("CF-Ray") != "abc123-IAD" {
			t.Errorf("CF-Ray header = %q", headers.Get("CF-Ray"))
		}
		var httpErr *HTTPError
		if !errors.As(err, &httpErr) {
			t.Fatalf("expected *HTTPError, got %T", err)
		}
		if strings.Contains(httpErr.Body, secret) {
			t.Errorf("HTTPError leaked secret: %q", httpErr.Body)
		}
		if len(httpErr.Body) > DefaultMaxErrorBodyBytes+32 {
			t.Errorf("HTTPError body too large: %d", len(httpErr.Body))
		}
		if !strings.HasSuffix(httpErr.Body, "...") {
			t.Errorf("expected truncated suffix on >4 KiB body")
		}
	})
}

func TestDoRetryAfterHandoffAndInRequestWait(t *testing.T) {
	t.Parallel()

	t.Run("long Retry-After returns RateLimitError immediately", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("slow down"))
		}))
		defer srv.Close()

		c := NewLoopbackClient(5 * time.Second)
		start := time.Now()
		_, _, attempts, err := Do(context.Background(), c, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		}, RetryConfig{
			MaxAttempts:            3,
			BaseDelay:              10 * time.Millisecond,
			MaxInRequestRetryAfter: 15 * time.Second,
		}, nil)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected RateLimitError")
		}
		var rl *RateLimitError
		if !errors.As(err, &rl) {
			t.Fatalf("expected *RateLimitError, got %T: %v", err, err)
		}
		if rl.RetryAfter != 60*time.Second || rl.StatusCode != http.StatusTooManyRequests {
			t.Errorf("unexpected RateLimitError: %+v", rl)
		}
		if attempts != 1 || calls.Load() != 1 {
			t.Errorf("expected single attempt handoff, got attempts=%d calls=%d", attempts, calls.Load())
		}
		if elapsed > 2*time.Second {
			t.Errorf("handoff took too long: %v", elapsed)
		}
	})

	t.Run("Retry-After exceeding ctx deadline hands off immediately", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()

		c := NewLoopbackClient(5 * time.Second)
		_, _, attempts, err := Do(ctx, c, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		}, RetryConfig{MaxAttempts: 3, MaxInRequestRetryAfter: 15 * time.Second}, nil)
		var rl *RateLimitError
		if !errors.As(err, &rl) {
			t.Fatalf("expected *RateLimitError, got %T: %v", err, err)
		}
		if attempts != 1 || calls.Load() != 1 {
			t.Errorf("expected 1 attempt, got %d/%d", attempts, calls.Load())
		}
	})

	t.Run("short Retry-After retries in request", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("recovered"))
		}))
		defer srv.Close()

		c := NewLoopbackClient(5 * time.Second)
		body, _, attempts, err := Do(context.Background(), c, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		}, RetryConfig{MaxAttempts: 3, MaxInRequestRetryAfter: 15 * time.Second}, nil)
		if err != nil {
			t.Fatalf("Do() error = %v", err)
		}
		if attempts != 2 || string(body) != "recovered" {
			t.Errorf("attempts=%d body=%q", attempts, string(body))
		}
	})

	t.Run("ParseRetryAfter seconds and HTTP-date", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
		if got := ParseRetryAfter("10", now); got != 10*time.Second {
			t.Errorf("ParseRetryAfter(10) = %v", got)
		}
		if got := ParseRetryAfter("999", now); got != 5*time.Minute {
			t.Errorf("ParseRetryAfter(999) = %v, want 5m", got)
		}
		if got := ParseRetryAfter("0", now); got != 0 {
			t.Errorf("ParseRetryAfter(0) = %v", got)
		}
		future := now.Add(42 * time.Second).Format(http.TimeFormat)
		if got := ParseRetryAfter(future, now); got != 42*time.Second {
			t.Errorf("ParseRetryAfter(HTTP-date) = %v, want 42s", got)
		}
		past := now.Add(-10 * time.Second).Format(http.TimeFormat)
		if got := ParseRetryAfter(past, now); got != 0 {
			t.Errorf("ParseRetryAfter(past) = %v, want 0", got)
		}
		if got := ParseRetryAfter("bogus", now); got != 0 {
			t.Errorf("ParseRetryAfter(bogus) = %v, want 0", got)
		}
	})
}

func TestDoExhausted5xxAndInvalidArgs(t *testing.T) {
	t.Parallel()

	if _, _, _, err := Do(context.Background(), nil, nil, RetryConfig{}, nil); err == nil {
		t.Fatal("expected error for nil client")
	}
	c := NewLoopbackClient(time.Second)
	if _, _, _, err := Do(context.Background(), c, nil, RetryConfig{}, nil); err == nil {
		t.Fatal("expected error for nil reqBuilder")
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("down"))
	}))
	defer srv.Close()

	_, _, attempts, err := Do(context.Background(), c, func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	}, RetryConfig{MaxAttempts: 2, BaseDelay: 5 * time.Millisecond}, nil)
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("expected *HTTPError, got %T: %v", err, err)
	}
	if httpErr.StatusCode != http.StatusServiceUnavailable || attempts != 2 || calls.Load() != 2 {
		t.Errorf("status=%d attempts=%d calls=%d", httpErr.StatusCode, attempts, calls.Load())
	}
}

func TestErrorFormattingAndEdgeCases(t *testing.T) {
	t.Parallel()

	// RateLimitError.Error() across all branches.
	for _, tc := range []struct {
		err  RateLimitError
		want string
	}{
		{RateLimitError{StatusCode: 429, RetryAfter: 5 * time.Second, Body: "slow"}, "retry after 5s): slow"},
		{RateLimitError{StatusCode: 429, RetryAfter: 5 * time.Second}, "retry after 5s)"},
		{RateLimitError{StatusCode: 429, Body: "slow"}, "HTTP 429): slow"},
		{RateLimitError{StatusCode: 429}, "HTTP 429)"},
	} {
		if got := tc.err.Error(); !strings.Contains(got, tc.want) {
			t.Errorf("RateLimitError.Error() = %q, want substring %q", got, tc.want)
		}
	}

	// HTTPError.Error() with and without body.
	eWithBody := &HTTPError{StatusCode: 500, Method: "POST", Endpoint: "https://ex.com", Body: "boom"}
	if got := eWithBody.Error(); !strings.Contains(got, "POST https://ex.com failed (HTTP 500): boom") {
		t.Errorf("HTTPError.Error() = %q", got)
	}
	eNoBody := &HTTPError{StatusCode: 502, Method: "GET", Endpoint: "https://ex.com"}
	if got := eNoBody.Error(); got != "GET https://ex.com failed (HTTP 502)" {
		t.Errorf("HTTPError.Error() = %q", got)
	}

	// ParseRetryAfter caps huge delta-seconds and far-future HTTP-dates at 5m without int64 overflow.
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for _, huge := range []string{"10000000000", "18446744074"} {
		if got := ParseRetryAfter(huge, now); got != 5*time.Minute {
			t.Errorf("ParseRetryAfter(%q) = %v, want 5m", huge, got)
		}
	}
	farFuture := now.Add(20 * time.Minute).Format(http.TimeFormat)
	if got := ParseRetryAfter(farFuture, now); got != 5*time.Minute {
		t.Errorf("ParseRetryAfter(farFuture) = %v, want 5m", got)
	}
	veryFarFuture := "Fri, 31 Dec 2999 23:59:59 GMT"
	if got := ParseRetryAfter(veryFarFuture, now); got != 5*time.Minute {
		t.Errorf("ParseRetryAfter(%q) = %v, want 5m", veryFarFuture, got)
	}

	// Redactor nil / empty / duplicate edge cases.
	var nilR *Redactor
	nilR.Add("secret-token-1234")
	if got := nilR.SanitizeError(nil, "", nil); got != "" {
		t.Errorf("SanitizeError(nil) = %q", got)
	}
	r := NewRedactor("duplicate-secret-1234", "duplicate-secret-1234", "")
	if got := r.SanitizeEndpoint(""); got != "" {
		t.Errorf("SanitizeEndpoint empty = %q", got)
	}
	if got := r.RedactString(""); got != "" {
		t.Errorf("RedactString empty = %q", got)
	}
	if got := r.RedactHeaders("", map[string]string{"Authorization": "Bearer abcdefgh"}); got != "" {
		t.Errorf("RedactHeaders empty = %q", got)
	}
}

type errReadCloser struct {
	readFn func([]byte) (int, error)
}

func (e errReadCloser) Read(p []byte) (int, error) { return e.readFn(p) }
func (e errReadCloser) Close() error               { return nil }

func TestDoBodyReadContextErrorPreserved(t *testing.T) {
	t.Parallel()

	t.Run("canceled during body read", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		c := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"X-Trace": {"abc"}},
					Body: errReadCloser{readFn: func([]byte) (int, error) {
						cancel()
						return 0, errors.New("stream aborted")
					}},
				}, nil
			}),
		}
		_, _, attempts, err := Do(ctx, c, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/stream?token=secret", nil)
		}, RetryConfig{MaxAttempts: 3, BaseDelay: 5 * time.Millisecond}, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected errors.Is(err, context.Canceled), got %v", err)
		}
		if attempts != 1 {
			t.Errorf("attempts = %d, want 1", attempts)
		}
		if strings.Contains(err.Error(), "token=secret") {
			t.Errorf("error leaked query string: %v", err)
		}
	})

	t.Run("deadline exceeded during body read", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		c := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{},
					Body: errReadCloser{readFn: func([]byte) (int, error) {
						<-ctx.Done()
						return 0, io.ErrUnexpectedEOF
					}},
				}, nil
			}),
		}
		_, _, attempts, err := Do(ctx, c, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/stream", nil)
		}, RetryConfig{MaxAttempts: 3, BaseDelay: 5 * time.Millisecond}, nil)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected errors.Is(err, context.DeadlineExceeded), got %v", err)
		}
		if attempts != 1 {
			t.Errorf("attempts = %d, want 1", attempts)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDoTransportErrorsDeadlinesAnd429Exhaustion(t *testing.T) {
	t.Parallel()

	t.Run("canceled context before first attempt", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		c := NewLoopbackClient(time.Second)
		_, _, attempts, err := Do(ctx, c, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:1", nil)
		}, RetryConfig{MaxAttempts: 2}, nil)
		if !errors.Is(err, context.Canceled) || attempts != 0 {
			t.Errorf("err=%v attempts=%d", err, attempts)
		}
	})

	t.Run("reqBuilder error is redacted", func(t *testing.T) {
		t.Parallel()
		r := NewRedactor("builder-secret-9999")
		c := NewLoopbackClient(time.Second)
		_, _, attempts, err := Do(context.Background(), c, func(ctx context.Context) (*http.Request, error) {
			return nil, errors.New("bad builder-secret-9999")
		}, RetryConfig{MaxAttempts: 2}, r)
		if err == nil || strings.Contains(err.Error(), "builder-secret-9999") || attempts != 1 {
			t.Errorf("err=%v attempts=%d", err, attempts)
		}
	})

	t.Run("transport error retries then fails with redaction", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		c := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				return nil, errors.New("dial failed with secret-header-val-1234")
			}),
		}
		_, _, attempts, err := Do(context.Background(), c, func(ctx context.Context) (*http.Request, error) {
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/ingest?token=leak", nil)
			req.Header.Set("Authorization", "Bearer secret-header-val-1234")
			return req, nil
		}, RetryConfig{MaxAttempts: 2, BaseDelay: 5 * time.Millisecond}, nil)
		if err == nil || attempts != 2 || calls.Load() != 2 {
			t.Fatalf("err=%v attempts=%d calls=%d", err, attempts, calls.Load())
		}
		if strings.Contains(err.Error(), "secret-header-val-1234") || strings.Contains(err.Error(), "token=leak") {
			t.Errorf("error leaked secret or query: %v", err)
		}
	})

	t.Run("transport error stops when wait exceeds deadline", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		c := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				return nil, errors.New("transient dial err")
			}),
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, _, attempts, err := Do(ctx, c, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com", nil)
		}, RetryConfig{MaxAttempts: 3, BaseDelay: 500 * time.Millisecond}, nil)
		if err == nil || attempts != 1 || calls.Load() != 1 {
			t.Errorf("err=%v attempts=%d calls=%d", err, attempts, calls.Load())
		}
	})

	t.Run("exhausted 429 without Retry-After returns RateLimitError", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("rate limited"))
		}))
		defer srv.Close()

		c := NewLoopbackClient(time.Second)
		_, _, attempts, err := Do(context.Background(), c, func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		}, RetryConfig{MaxAttempts: 2, BaseDelay: 5 * time.Millisecond}, nil)
		var rl *RateLimitError
		if !errors.As(err, &rl) || attempts != 2 {
			t.Errorf("expected *RateLimitError after 2 attempts, got %T (%v) attempts=%d", err, err, attempts)
		}
	})

	t.Run("429 and 503 backoff exceeding deadline hand off immediately", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
			status := status
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			}))
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			c := NewLoopbackClient(time.Second)
			_, _, attempts, err := Do(ctx, c, func(ctx context.Context) (*http.Request, error) {
				return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
			}, RetryConfig{MaxAttempts: 3, BaseDelay: 500 * time.Millisecond}, nil)
			if attempts != 1 || err == nil {
				t.Errorf("status=%d: expected 1 attempt and error, got attempts=%d err=%v", status, attempts, err)
			}
			if status == http.StatusTooManyRequests {
				var rl *RateLimitError
				if !errors.As(err, &rl) {
					t.Errorf("status=429: expected *RateLimitError, got %T", err)
				}
			} else {
				var he *HTTPError
				if !errors.As(err, &he) {
					t.Errorf("status=503: expected *HTTPError, got %T", err)
				}
			}
		}
	})
}
