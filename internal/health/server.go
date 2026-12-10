package health

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/httpclient"
)

// Phase represents the top-level lifecycle phase of the collector.
type Phase string

const (
	PhaseStarting        Phase = "starting"
	PhaseRunning         Phase = "running"
	PhaseDiscoveryFailed Phase = "discovery_failed"
)

// ErrorClass is a bounded 5-value enum classifying a source's most recent error.
type ErrorClass string

const (
	ErrorNone        ErrorClass = ""
	ErrorAuth        ErrorClass = "auth_error"
	ErrorRateLimited ErrorClass = "rate_limited"
	ErrorPoll        ErrorClass = "poll_error"
	ErrorSink        ErrorClass = "sink_error"
	ErrorCheckpoint  ErrorClass = "checkpoint_error"
)

const minStaleThreshold = 5 * time.Minute

// SourceSpec registers an active source with its polling interval.
type SourceSpec struct {
	Name     string
	Interval time.Duration
}

// SourceHealthJSON is the JSON representation of a single source's health state.
type SourceHealthJSON struct {
	Status            string `json:"status"`
	LastSuccess       string `json:"last_success,omitempty"`
	LastErrorClass    string `json:"last_error_class,omitempty"`
	ConsecutiveErrors int    `json:"consecutive_errors"`
	Successes         int64  `json:"successes"`
	Errors            int64  `json:"errors"`
}

// HealthEnvelope is the shared JSON response envelope for /healthz and /readyz.
type HealthEnvelope struct {
	Status  string                      `json:"status"`
	Phase   Phase                       `json:"phase"`
	Reason  string                      `json:"reason,omitempty"`
	Sources map[string]SourceHealthJSON `json:"sources"`
}

// Snapshot is a point-in-time read of Tracker state.
type Snapshot struct {
	Phase          Phase
	PhaseRunningAt time.Time
	Now            time.Time
	Sources        map[string]SourceSnapshot
}

// SourceSnapshot holds a point-in-time copy of one source's state.
type SourceSnapshot struct {
	Interval          time.Duration
	InError           bool
	LastSuccess       time.Time
	LastErrorClass    ErrorClass
	ConsecutiveErrors int
	Successes         int64
	Errors            int64
}

type sourceState struct {
	interval          time.Duration
	inError           bool
	lastSuccess       time.Time
	lastErrorClass    ErrorClass
	consecutiveErrors int
	successes         int64
	errors            int64
}

// Tracker maintains live collector lifecycle phase and per-source poll health.
// It is always instantiated even when no HTTP health server is configured.
type Tracker struct {
	mu             sync.RWMutex
	phase          Phase
	phaseRunningAt time.Time
	sources        map[string]*sourceState
	nowFunc        func() time.Time
}

// NewTracker constructs a Tracker initialized in PhaseStarting.
func NewTracker() *Tracker {
	return &Tracker{
		phase:   PhaseStarting,
		sources: make(map[string]*sourceState),
		nowFunc: time.Now,
	}
}

func (t *Tracker) now() time.Time {
	if t.nowFunc != nil {
		return t.nowFunc().UTC()
	}
	return time.Now().UTC()
}

// RegisterSources pre-registers active sources with their configured intervals.
func (t *Tracker) RegisterSources(specs []SourceSpec) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, spec := range specs {
		if spec.Name == "" {
			continue
		}
		if existing, ok := t.sources[spec.Name]; ok {
			existing.interval = spec.Interval
			continue
		}
		t.sources[spec.Name] = &sourceState{
			interval: spec.Interval,
		}
	}
}

// SetPhase updates the collector lifecycle phase.
func (t *Tracker) SetPhase(phase Phase) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.phase = phase
	if phase == PhaseRunning && t.phaseRunningAt.IsZero() {
		t.phaseRunningAt = t.now()
	}
}

// RecordPoll records a completed poll outcome for a source.
func (t *Tracker) RecordPoll(source string, errClass ErrorClass) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.sources[source]
	if !ok {
		st = &sourceState{}
		t.sources[source] = st
	}
	if errClass == ErrorNone {
		st.inError = false
		st.lastErrorClass = ErrorNone
		st.consecutiveErrors = 0
		st.successes++
		st.lastSuccess = t.now()
		return
	}
	st.inError = true
	st.lastErrorClass = errClass
	st.consecutiveErrors++
	st.errors++
}

// UnhealthySources returns a sorted list of source names currently in error.
func (t *Tracker) UnhealthySources() []string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	var out []string
	for name, st := range t.sources {
		if st.inError {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Snapshot returns a consistent point-in-time copy of tracker state.
func (t *Tracker) Snapshot(now time.Time) Snapshot {
	if now.IsZero() {
		now = t.now()
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	srcs := make(map[string]SourceSnapshot, len(t.sources))
	for name, st := range t.sources {
		srcs[name] = SourceSnapshot{
			Interval:          st.interval,
			InError:           st.inError,
			LastSuccess:       st.lastSuccess,
			LastErrorClass:    st.lastErrorClass,
			ConsecutiveErrors: st.consecutiveErrors,
			Successes:         st.successes,
			Errors:            st.errors,
		}
	}
	return Snapshot{
		Phase:          t.phase,
		PhaseRunningAt: t.phaseRunningAt,
		Now:            now.UTC(),
		Sources:        srcs,
	}
}

func (s Snapshot) toSourcesJSON() map[string]SourceHealthJSON {
	out := make(map[string]SourceHealthJSON, len(s.Sources))
	for name, st := range s.Sources {
		status := "starting"
		if st.InError {
			status = "error"
		} else if st.Successes > 0 {
			status = "ok"
		}
		var lastSuccess string
		if !st.LastSuccess.IsZero() {
			lastSuccess = st.LastSuccess.UTC().Format(time.RFC3339)
		}
		out[name] = SourceHealthJSON{
			Status:            status,
			LastSuccess:       lastSuccess,
			LastErrorClass:    string(st.LastErrorClass),
			ConsecutiveErrors: st.ConsecutiveErrors,
			Successes:         st.Successes,
			Errors:            st.Errors,
		}
	}
	return out
}

// Liveness evaluates /healthz status code and JSON envelope.
func (s Snapshot) Liveness() (int, HealthEnvelope) {
	env := HealthEnvelope{
		Phase:   s.Phase,
		Sources: s.toSourcesJSON(),
	}
	switch s.Phase {
	case PhaseDiscoveryFailed:
		env.Status = "unhealthy"
		env.Reason = "discovery_failed"
		return http.StatusServiceUnavailable, env
	case PhaseStarting:
		env.Status = "starting"
		return http.StatusOK, env
	default:
		if len(s.Sources) == 0 {
			env.Status = "unhealthy"
			env.Reason = "no_active_sources"
			return http.StatusServiceUnavailable, env
		}
		for _, st := range s.Sources {
			if st.InError {
				env.Status = "degraded"
				env.Reason = "source_errors"
				return http.StatusOK, env
			}
		}
		env.Status = "ok"
		return http.StatusOK, env
	}
}

// Readiness evaluates /readyz status code and JSON envelope.
func (s Snapshot) Readiness() (int, HealthEnvelope) {
	env := HealthEnvelope{
		Phase:   s.Phase,
		Sources: s.toSourcesJSON(),
	}
	switch s.Phase {
	case PhaseDiscoveryFailed:
		env.Status = "unhealthy"
		env.Reason = "discovery_failed"
		return http.StatusServiceUnavailable, env
	case PhaseStarting:
		env.Status = "starting"
		env.Reason = "starting"
		return http.StatusServiceUnavailable, env
	default:
		total := len(s.Sources)
		if total == 0 {
			env.Status = "unhealthy"
			env.Reason = "no_active_sources"
			return http.StatusServiceUnavailable, env
		}

		var inErrorCount, succeededCount, completedCount int
		var failedWithoutSuccess, anyStale bool
		for _, st := range s.Sources {
			if st.InError {
				inErrorCount++
				if st.Successes == 0 {
					failedWithoutSuccess = true
				}
			}
			if st.Successes > 0 {
				succeededCount++
			}
			if st.Successes > 0 || st.Errors > 0 {
				completedCount++
			}
			threshold := 3 * st.Interval
			if threshold < minStaleThreshold {
				threshold = minStaleThreshold
			}
			if !st.LastSuccess.IsZero() {
				if s.Now.Sub(st.LastSuccess) > threshold {
					anyStale = true
				}
			} else if !s.PhaseRunningAt.IsZero() && s.Now.Sub(s.PhaseRunningAt) > threshold {
				anyStale = true
			}
		}

		if inErrorCount == total {
			env.Status = "unhealthy"
			env.Reason = "all_sources_failing"
			return http.StatusServiceUnavailable, env
		}
		if anyStale {
			env.Status = "degraded"
			env.Reason = "source_stale"
			return http.StatusServiceUnavailable, env
		}
		if completedCount == 0 {
			env.Status = "starting"
			env.Reason = "awaiting_first_poll"
			return http.StatusServiceUnavailable, env
		}
		if failedWithoutSuccess || succeededCount == 0 {
			env.Status = "degraded"
			env.Reason = "source_errors"
			return http.StatusServiceUnavailable, env
		}
		env.Status = "ok"
		return http.StatusOK, env
	}
}

// Server serves /healthz, /readyz, and optionally a mounted /metrics handler.
type Server struct {
	listenAddr string
	tracker    *Tracker

	mu          sync.RWMutex
	metricsPath string
	metricsH    http.Handler
	server      *http.Server
	boundAddr   string
}

// NewServer constructs an HTTP health server backed by tracker.
func NewServer(listenAddr string, tracker *Tracker) *Server {
	if tracker == nil {
		tracker = NewTracker()
	}
	return &Server{
		listenAddr: listenAddr,
		tracker:    tracker,
	}
}

// MountMetrics registers an optional Prometheus /metrics handler on the server.
func (s *Server) MountMetrics(path string, h http.Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if path == "" {
		path = "/metrics"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if path == "/healthz" || path == "/readyz" {
		return
	}
	s.metricsPath = path
	s.metricsH = h
}

// Handler returns the HTTP handler serving /healthz, /readyz, and any mounted metrics handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/readyz", s.handleReadyz)

	s.mu.RLock()
	mPath := s.metricsPath
	mH := s.metricsH
	s.mu.RUnlock()
	if mH != nil && mPath != "" && mPath != "/healthz" && mPath != "/readyz" {
		mux.Handle(mPath, mH)
	}
	return mux
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	code, env := s.tracker.Snapshot(s.tracker.now()).Liveness()
	writeHealthJSON(w, r, code, env)
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	code, env := s.tracker.Snapshot(s.tracker.now()).Readiness()
	writeHealthJSON(w, r, code, env)
}

func writeHealthJSON(w http.ResponseWriter, r *http.Request, statusCode int, env HealthEnvelope) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	if r.Method == http.MethodHead {
		return
	}
	_ = json.NewEncoder(w).Encode(env)
}

// Start binds listenAddr and serves requests until ctx is canceled or Shutdown is called.
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("health server listen %s: %w", s.listenAddr, err)
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	s.mu.Lock()
	s.server = srv
	s.boundAddr = ln.Addr().String()
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}

// Addr returns the listener's bound address (or configured listenAddr before Start).
func (s *Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.boundAddr != "" {
		return s.boundAddr
	}
	return s.listenAddr
}

// Shutdown gracefully stops the running HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.RLock()
	srv := s.server
	s.mu.RUnlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

// ResolveLocalHealthURLs maps a configured listen address to one or more
// loopback /healthz target URLs for the -healthcheck CLI probe.
func ResolveLocalHealthURLs(listenAddr string) ([]string, error) {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		return nil, errors.New("empty health listen address")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return nil, fmt.Errorf("invalid health listen address %q", listenAddr)
	}
	switch host {
	case "":
		return []string{
			"http://127.0.0.1:" + port + "/healthz",
			"http://[::1]:" + port + "/healthz",
		}, nil
	case "0.0.0.0":
		return []string{"http://127.0.0.1:" + port + "/healthz"}, nil
	case "::":
		return []string{"http://[::1]:" + port + "/healthz"}, nil
	default:
		return []string{"http://" + net.JoinHostPort(host, port) + "/healthz"}, nil
	}
}

// RunHealthcheck issues a GET /healthz probe against targetURLs in order using
// a loopback HTTP client with Proxy disabled, returning nil on the first 2xx response.
func RunHealthcheck(ctx context.Context, targetURLs []string, timeout time.Duration) error {
	if len(targetURLs) == 0 {
		return errors.New("no healthcheck target URLs provided")
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	client := httpclient.NewLoopbackClient(timeout)
	var lastErr error
	for _, target := range targetURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			lastErr = fmt.Errorf("healthcheck request %s: %w", target, err)
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("healthcheck %s: %w", target, err)
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("healthcheck %s returned HTTP %d", target, resp.StatusCode)
	}
	return lastErr
}
