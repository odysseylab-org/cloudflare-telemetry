package sinks

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

const (
	metricLastSuccessTS = "cloudflare_telemetry_last_success_timestamp_seconds"
	metricPollErrors    = "cloudflare_telemetry_poll_errors_total"
)

type metricSeries struct {
	labels map[string]string
	value  float64
}

type metricFamily struct {
	name       string
	help       string
	metricType model.MetricType
	series     map[string]*metricSeries
}

// PrometheusSink is a thread-safe Prometheus/OpenMetrics HTTP exposition server
// exposing /metrics (configurable) and /healthz.
type PrometheusSink struct {
	listenAddr string
	path       string

	mu       sync.RWMutex
	families map[string]*metricFamily

	srvMu sync.Mutex
	srv   *http.Server
	addr  string
}

// NewPrometheusSink creates a PrometheusSink from config.
func NewPrometheusSink(cfg config.PrometheusSinkConfig) *PrometheusSink {
	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		listenAddr = ":9108"
	}
	path := strings.TrimSpace(cfg.Path)
	if path == "" {
		path = "/metrics"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return &PrometheusSink{
		listenAddr: listenAddr,
		path:       path,
		families:   make(map[string]*metricFamily),
	}
}

// Name returns the sink identifier.
func (s *PrometheusSink) Name() string {
	return "prometheus"
}

// WriteMetrics accumulates counter deltas monotonically and overwrites gauge values.
func (s *PrometheusSink) WriteMetrics(_ context.Context, samples []model.MetricSample) error {
	if len(samples) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, sample := range samples {
		if sample.Name == "" || math.IsNaN(sample.Value) || math.IsInf(sample.Value, 0) {
			continue
		}
		mType := sample.Type
		if mType == "" {
			mType = model.MetricGauge
		}
		fam := s.getOrCreateFamilyLocked(sample.Name, sample.Help, mType)
		key := canonicalLabelKey(sample.Labels)
		ser, ok := fam.series[key]
		if !ok {
			ser = &metricSeries{
				labels: copyLabels(sample.Labels),
			}
			fam.series[key] = ser
		}

		switch fam.metricType {
		case model.MetricCounter:
			if sample.Value >= 0 {
				ser.value += sample.Value
			}
		default:
			ser.value = sample.Value
		}
	}
	return nil
}

// RecordPollResult updates internal exporter health metrics for a source poll.
func (s *PrometheusSink) RecordPollResult(source string, err error) {
	if source == "" {
		return
	}
	labels := map[string]string{"source": source}
	key := canonicalLabelKey(labels)

	s.mu.Lock()
	defer s.mu.Unlock()

	errFam := s.getOrCreateFamilyLocked(
		metricPollErrors,
		"Total number of Cloudflare telemetry poll errors by source.",
		model.MetricCounter,
	)
	errSeries, ok := errFam.series[key]
	if !ok {
		errSeries = &metricSeries{labels: copyLabels(labels)}
		errFam.series[key] = errSeries
	}
	if err != nil {
		errSeries.value++
		return
	}

	tsFam := s.getOrCreateFamilyLocked(
		metricLastSuccessTS,
		"Unix timestamp of the last successful Cloudflare telemetry poll by source.",
		model.MetricGauge,
	)
	tsSeries, ok := tsFam.series[key]
	if !ok {
		tsSeries = &metricSeries{labels: copyLabels(labels)}
		tsFam.series[key] = tsSeries
	}
	tsSeries.value = float64(time.Now().UTC().Unix())
}

func (s *PrometheusSink) getOrCreateFamilyLocked(name, help string, mType model.MetricType) *metricFamily {
	fam, ok := s.families[name]
	if !ok {
		fam = &metricFamily{
			name:       name,
			help:       help,
			metricType: mType,
			series:     make(map[string]*metricSeries),
		}
		s.families[name] = fam
	} else if fam.help == "" && help != "" {
		fam.help = help
	}
	return fam
}

// Handler returns the HTTP handler serving the metrics endpoint and /healthz.
func (s *PrometheusSink) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(s.path, s.handleMetrics)
	mux.HandleFunc("/healthz", s.handleHealthz)
	return mux
}

func (s *PrometheusSink) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(s.Render()))
}

func (s *PrometheusSink) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

// Render formats all stored metric families in Prometheus text exposition format.
func (s *PrometheusSink) Render() string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	names := make([]string, 0, len(s.families))
	for name := range s.families {
		names = append(names, name)
	}
	sort.Strings(names)

	var b strings.Builder
	for _, name := range names {
		fam := s.families[name]
		if len(fam.series) == 0 {
			continue
		}
		if fam.help != "" {
			b.WriteString("# HELP ")
			b.WriteString(fam.name)
			b.WriteByte(' ')
			b.WriteString(escapeHelp(fam.help))
			b.WriteByte('\n')
		}
		b.WriteString("# TYPE ")
		b.WriteString(fam.name)
		b.WriteByte(' ')
		if fam.metricType == model.MetricCounter {
			b.WriteString("counter")
		} else {
			b.WriteString("gauge")
		}
		b.WriteByte('\n')

		keys := make([]string, 0, len(fam.series))
		for k := range fam.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			ser := fam.series[k]
			b.WriteString(fam.name)
			if len(ser.labels) > 0 {
				b.WriteByte('{')
				writeFormattedLabels(&b, ser.labels)
				b.WriteByte('}')
			}
			b.WriteByte(' ')
			b.WriteString(strconv.FormatFloat(ser.value, 'g', -1, 64))
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// Start binds the configured listen address and starts serving HTTP requests in the background.
func (s *PrometheusSink) Start(ctx context.Context) error {
	s.srvMu.Lock()
	if s.srv != nil {
		s.srvMu.Unlock()
		return errors.New("prometheus server already started")
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.listenAddr)
	if err != nil {
		s.srvMu.Unlock()
		return fmt.Errorf("listen %s: %w", s.listenAddr, err)
	}

	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.srv = srv
	s.addr = ln.Addr().String()
	s.srvMu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

// Addr returns the bound listener address after Start succeeds, or the configured address.
func (s *PrometheusSink) Addr() string {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	if s.addr != "" {
		return s.addr
	}
	return s.listenAddr
}

// Shutdown gracefully stops the HTTP server.
func (s *PrometheusSink) Shutdown(ctx context.Context) error {
	s.srvMu.Lock()
	srv := s.srv
	s.srv = nil
	s.srvMu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

func copyLabels(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func writeFormattedLabels(b *strings.Builder, labels map[string]string) {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k)
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(labels[k]))
		b.WriteByte('"')
	}
}

func escapeLabelValue(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(v[i])
		}
	}
	return b.String()
}

func escapeHelp(h string) string {
	var b strings.Builder
	b.Grow(len(h))
	for i := 0; i < len(h); i++ {
		switch h[i] {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(h[i])
		}
	}
	return b.String()
}
