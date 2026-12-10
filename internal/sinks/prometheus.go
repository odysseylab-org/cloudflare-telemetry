package sinks

import (
	"context"
	"math"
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
	metricLastSuccessTS  = "cloudflare_telemetry_last_success_timestamp_seconds"
	metricPollErrors     = "cloudflare_telemetry_poll_errors_total"
	metricBuildInfo      = "cloudflare_telemetry_info"
	metricSourceEvents   = "cloudflare_telemetry_source_events_total"
	metricSinkEvents     = "cloudflare_telemetry_sink_events_total"
	metricSinkDeliveries = "cloudflare_telemetry_sink_deliveries_total"
	metricCheckpointOps  = "cloudflare_telemetry_checkpoint_operations_total"
	metricLossEvents     = "cloudflare_telemetry_loss_events_total"
	metricPollDuration   = "cloudflare_telemetry_poll_duration_seconds"
	metricSeriesDropped  = "cloudflare_telemetry_series_dropped_total"

	defaultMaxSeriesPerFamily = 5000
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

// PrometheusSink is a thread-safe in-process Prometheus/OpenMetrics metric store
// exposing MetricsHandler() for mounting on internal/health.Server.
type PrometheusSink struct {
	mu           sync.RWMutex
	families     map[string]*metricFamily
	sourceGauges map[string]map[string]struct{}
}

// NewPrometheusSink creates a PrometheusSink from config.
func NewPrometheusSink(_ config.PrometheusSinkConfig) *PrometheusSink {
	s := &PrometheusSink{
		families:     make(map[string]*metricFamily),
		sourceGauges: make(map[string]map[string]struct{}),
	}
	s.SetBuildInfo("unknown")
	return s
}

// SetBuildInfo sets the cloudflare_telemetry_info{version="..."} build info gauge to 1.
func (s *PrometheusSink) SetBuildInfo(version string) {
	v := strings.TrimSpace(version)
	if v == "" {
		v = "unknown"
	}
	labels := map[string]string{"version": v}
	key := canonicalLabelKey(labels)

	s.mu.Lock()
	defer s.mu.Unlock()

	fam := s.getOrCreateFamilyLocked(
		metricBuildInfo,
		"Build information for cloudflare-telemetry.",
		model.MetricGauge,
	)
	fam.series = map[string]*metricSeries{
		key: {
			labels: labels,
			value:  1,
		},
	}
}

// Name returns the sink identifier.
func (s *PrometheusSink) Name() string {
	return "prometheus"
}

// InitSources pre-initializes poll error counters to zero for every active source
// so PromQL increase() alerts fire on the first error after restart.
func (s *PrometheusSink) InitSources(names []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	errFam := s.getOrCreateFamilyLocked(
		metricPollErrors,
		"Total number of Cloudflare telemetry fetch/poll errors by source.",
		model.MetricCounter,
	)
	for _, name := range names {
		if name == "" {
			continue
		}
		labels := map[string]string{"source": name}
		key := canonicalLabelKey(labels)
		if _, ok := errFam.series[key]; !ok {
			errFam.series[key] = &metricSeries{labels: labels}
		}
	}
}

// InitSinks pre-initializes sink delivery and checkpoint operation counters to zero.
func (s *PrometheusSink) InitSinks(specs []SinkSpec) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delivFam := s.getOrCreateFamilyLocked(
		metricSinkDeliveries,
		"Total number of Cloudflare telemetry sink batch deliveries by sink, signal, required, and status.",
		model.MetricCounter,
	)
	for _, spec := range specs {
		if spec.Name == "" || spec.Signal == "" {
			continue
		}
		reqStr := "false"
		if spec.Required {
			reqStr = "true"
		}
		for _, status := range []string{"ok", "error"} {
			labels := map[string]string{
				"sink":     spec.Name,
				"signal":   spec.Signal,
				"required": reqStr,
				"status":   status,
			}
			key := canonicalLabelKey(labels)
			if _, ok := delivFam.series[key]; !ok {
				delivFam.series[key] = &metricSeries{labels: labels}
			}
		}
	}

	cpFam := s.getOrCreateFamilyLocked(
		metricCheckpointOps,
		"Total number of Cloudflare telemetry checkpoint operations by op and status.",
		model.MetricCounter,
	)
	for _, op := range []string{"get", "set"} {
		for _, status := range []string{"ok", "error"} {
			labels := map[string]string{
				"op":     op,
				"status": status,
			}
			key := canonicalLabelKey(labels)
			if _, ok := cpFam.series[key]; !ok {
				cpFam.series[key] = &metricSeries{labels: labels}
			}
		}
	}
}

// WriteMetrics accumulates counter deltas monotonically and replaces gauge series per call.
func (s *PrometheusSink) WriteMetrics(_ context.Context, samples []model.MetricSample) error {
	if len(samples) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.writeMetricsLocked("", samples)
	return nil
}

// WriteSourceMetrics updates metrics for a successful poll from source, clearing
// stale gauge label sets and any gauge families previously emitted by source
// that were omitted from samples.
func (s *PrometheusSink) WriteSourceMetrics(ctx context.Context, source string, samples []model.MetricSample) error {
	if source == "" {
		return s.WriteMetrics(ctx, samples)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.writeMetricsLocked(source, samples)
	return nil
}

func (s *PrometheusSink) writeMetricsLocked(source string, samples []model.MetricSample) {
	resetGauges := make(map[string]bool)
	var currentGauges map[string]struct{}
	if source != "" {
		currentGauges = make(map[string]struct{})
	}

	for _, sample := range samples {
		if sample.Name == "" || math.IsNaN(sample.Value) || math.IsInf(sample.Value, 0) {
			continue
		}
		mType := sample.Type
		if mType == "" {
			mType = model.MetricGauge
		}
		fam := s.getOrCreateFamilyLocked(sample.Name, sample.Help, mType)
		if fam.metricType != model.MetricCounter {
			if source != "" {
				currentGauges[fam.name] = struct{}{}
			}
			if !resetGauges[fam.name] {
				fam.series = make(map[string]*metricSeries)
				resetGauges[fam.name] = true
			}
		}

		key := canonicalLabelKey(sample.Labels)
		ser, ok := fam.series[key]
		if !ok {
			if fam.metricType == model.MetricCounter && len(fam.series) >= defaultMaxSeriesPerFamily {
				dropFam := s.getOrCreateFamilyLocked(
					metricSeriesDropped,
					"Total metric samples dropped due to per-family series cardinality cap.",
					model.MetricCounter,
				)
				dropLabels := map[string]string{"family": fam.name}
				dropKey := canonicalLabelKey(dropLabels)
				dropSer, ok := dropFam.series[dropKey]
				if !ok {
					dropSer = &metricSeries{labels: dropLabels}
					dropFam.series[dropKey] = dropSer
				}
				dropSer.value++
				continue
			}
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

	if source != "" {
		for name := range s.sourceGauges[source] {
			if _, ok := currentGauges[name]; ok {
				continue
			}
			if fam, exists := s.families[name]; exists && fam.metricType != model.MetricCounter {
				fam.series = make(map[string]*metricSeries)
			}
		}
		if len(currentGauges) > 0 {
			s.sourceGauges[source] = currentGauges
		} else {
			delete(s.sourceGauges, source)
		}
	}
}

// RecordSourcePoll updates source poll duration, ingested event totals, fetch/poll
// error counter (only when pollErr != nil), and last success timestamp (only when cycleOK).
func (s *PrometheusSink) RecordSourcePoll(source string, events int, duration time.Duration, pollErr error, cycleOK bool) {
	if source == "" {
		return
	}
	labels := map[string]string{"source": source}
	key := canonicalLabelKey(labels)

	s.mu.Lock()
	defer s.mu.Unlock()

	errFam := s.getOrCreateFamilyLocked(
		metricPollErrors,
		"Total number of Cloudflare telemetry fetch/poll errors by source.",
		model.MetricCounter,
	)
	errSeries, ok := errFam.series[key]
	if !ok {
		errSeries = &metricSeries{labels: copyLabels(labels)}
		errFam.series[key] = errSeries
	}
	if pollErr != nil {
		errSeries.value++
	}

	if cycleOK {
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

	durFam := s.getOrCreateFamilyLocked(
		metricPollDuration,
		"Duration in seconds of the most recent Cloudflare telemetry source poll.",
		model.MetricGauge,
	)
	durSeries, ok := durFam.series[key]
	if !ok {
		durSeries = &metricSeries{labels: copyLabels(labels)}
		durFam.series[key] = durSeries
	}
	durSeries.value = duration.Seconds()

	evFam := s.getOrCreateFamilyLocked(
		metricSourceEvents,
		"Total number of Cloudflare telemetry log events ingested by source.",
		model.MetricCounter,
	)
	evSeries, ok := evFam.series[key]
	if !ok {
		evSeries = &metricSeries{labels: copyLabels(labels)}
		evFam.series[key] = evSeries
	}
	if events > 0 {
		evSeries.value += float64(events)
	}
}

// RecordSinkDelivery updates cloudflare_telemetry_sink_deliveries_total across
// all signals and keeps cloudflare_telemetry_sink_events_total scoped to logs.
func (s *PrometheusSink) RecordSinkDelivery(ev DeliveryEvent) {
	if ev.Sink == "" {
		return
	}
	status := "ok"
	if ev.Err != nil {
		status = "error"
	}
	reqStr := "false"
	if ev.Required {
		reqStr = "true"
	}
	signal := ev.Signal
	if signal == "" {
		signal = "logs"
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	delivLabels := map[string]string{
		"sink":     ev.Sink,
		"signal":   signal,
		"required": reqStr,
		"status":   status,
	}
	delivKey := canonicalLabelKey(delivLabels)
	delivFam := s.getOrCreateFamilyLocked(
		metricSinkDeliveries,
		"Total number of Cloudflare telemetry sink batch deliveries by sink, signal, required, and status.",
		model.MetricCounter,
	)
	delivSer, ok := delivFam.series[delivKey]
	if !ok {
		delivSer = &metricSeries{labels: delivLabels}
		delivFam.series[delivKey] = delivSer
	}
	delivSer.value++

	if signal == "logs" {
		evLabels := map[string]string{
			"sink":   ev.Sink,
			"status": status,
		}
		evKey := canonicalLabelKey(evLabels)
		evFam := s.getOrCreateFamilyLocked(
			metricSinkEvents,
			"Total number of Cloudflare telemetry log events delivered by sink and status.",
			model.MetricCounter,
		)
		evSer, ok := evFam.series[evKey]
		if !ok {
			evSer = &metricSeries{labels: evLabels}
			evFam.series[evKey] = evSer
		}
		if ev.ItemCount > 0 {
			evSer.value += float64(ev.ItemCount)
		}
	}
}

// RecordCheckpointOp records a checkpoint get or set operation outcome.
func (s *PrometheusSink) RecordCheckpointOp(op string, err error) {
	if op == "" {
		return
	}
	status := "ok"
	if err != nil {
		status = "error"
	}
	labels := map[string]string{
		"op":     op,
		"status": status,
	}
	key := canonicalLabelKey(labels)

	s.mu.Lock()
	defer s.mu.Unlock()

	fam := s.getOrCreateFamilyLocked(
		metricCheckpointOps,
		"Total number of Cloudflare telemetry checkpoint operations by op and status.",
		model.MetricCounter,
	)
	ser, ok := fam.series[key]
	if !ok {
		ser = &metricSeries{labels: labels}
		fam.series[key] = ser
	}
	ser.value++
}

// RecordLossEvent records a lossy-boundary event (truncated, window_clamped,
// host_overflow, dedupe_evict, poll_overrun).
func (s *PrometheusSink) RecordLossEvent(source, reason string, n float64) {
	if source == "" || reason == "" || n <= 0 || math.IsNaN(n) || math.IsInf(n, 0) {
		return
	}
	labels := map[string]string{
		"source": source,
		"reason": reason,
	}
	key := canonicalLabelKey(labels)

	s.mu.Lock()
	defer s.mu.Unlock()

	fam := s.getOrCreateFamilyLocked(
		metricLossEvents,
		"Total number of Cloudflare telemetry lossy-boundary events by source and reason.",
		model.MetricCounter,
	)
	ser, ok := fam.series[key]
	if !ok {
		ser = &metricSeries{labels: labels}
		fam.series[key] = ser
	}
	ser.value += n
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

// MetricsHandler returns an http.Handler serving Prometheus text exposition format.
func (s *PrometheusSink) MetricsHandler() http.Handler {
	return http.HandlerFunc(s.handleMetrics)
}

func (s *PrometheusSink) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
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
