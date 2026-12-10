package sinks

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

// LogSink receives normalized Cloudflare log events.
type LogSink interface {
	Name() string
	WriteLogs(ctx context.Context, events []model.LogEvent) error
}

// MetricSink receives normalized Cloudflare metric samples.
type MetricSink interface {
	Name() string
	WriteMetrics(ctx context.Context, samples []model.MetricSample) error
}

// SourceMetricSink is an optional extension of MetricSink scoped by source name
// so stateful in-process sinks (such as PrometheusSink) can clear gauge families
// omitted on a successful poll.
type SourceMetricSink interface {
	MetricSink
	WriteSourceMetrics(ctx context.Context, source string, samples []model.MetricSample) error
}

// SinkSpec describes a registered sink for startup zero-initialization and inventory logs.
type SinkSpec struct {
	Name     string
	Signal   string // "logs" | "metrics"
	Required bool
}

// DeliveryEvent captures the outcome of a single sink delivery attempt across logs or metrics.
type DeliveryEvent struct {
	Sink      string
	Signal    string // "logs" | "metrics"
	ItemCount int
	Duration  time.Duration
	Required  bool
	Err       error
}

// DeliveryObserver is invoked after each per-sink log or metric delivery attempt.
type DeliveryObserver func(ctx context.Context, ev DeliveryEvent)

// DispatchResult separates required sink errors from optional sink errors and
// indicates whether in-process local metric sinks applied the batch.
type DispatchResult struct {
	RequiredErr  error
	OptionalErr  error
	LocalApplied bool
}

type namedSink interface {
	Name() string
}

type logSinkEntry struct {
	sink     LogSink
	required bool
}

type metricSinkEntry struct {
	sink     MetricSink
	required bool
}

// Fanout dispatches log events and metric samples to all registered sinks,
// separating required vs. optional failures and ordering remote push metric
// sinks ahead of in-process SourceMetricSink counters to prevent double-counting.
type Fanout struct {
	logSinks    []logSinkEntry
	metricSinks []metricSinkEntry

	obsMu    sync.RWMutex
	observer DeliveryObserver
}

// NewFanout creates a Fanout dispatcher with the provided log and metric sinks
// (all defaulting to required=true).
func NewFanout(logSinks []LogSink, metricSinks []MetricSink) *Fanout {
	f := &Fanout{}
	for _, s := range logSinks {
		if s != nil {
			f.logSinks = append(f.logSinks, logSinkEntry{sink: s, required: true})
		}
	}
	for _, s := range metricSinks {
		if s != nil {
			f.metricSinks = append(f.metricSinks, metricSinkEntry{sink: s, required: true})
		}
	}
	return f
}

// SetDeliveryObserver registers a callback invoked after each log or metric sink delivery attempt.
func (f *Fanout) SetDeliveryObserver(fn DeliveryObserver) {
	f.obsMu.Lock()
	f.observer = fn
	f.obsMu.Unlock()
}

// AddLogSink appends a LogSink to the fanout dispatcher.
func (f *Fanout) AddLogSink(s LogSink, required bool) {
	if s != nil {
		f.logSinks = append(f.logSinks, logSinkEntry{sink: s, required: required})
	}
}

// AddMetricSink appends a MetricSink to the fanout dispatcher.
func (f *Fanout) AddMetricSink(s MetricSink, required bool) {
	if s != nil {
		f.metricSinks = append(f.metricSinks, metricSinkEntry{sink: s, required: required})
	}
}

// SinkSpecs returns metadata for all registered log and metric sinks.
func (f *Fanout) SinkSpecs() []SinkSpec {
	specs := make([]SinkSpec, 0, len(f.logSinks)+len(f.metricSinks))
	for i, e := range f.logSinks {
		specs = append(specs, SinkSpec{
			Name:     sinkLabel(e.sink, i),
			Signal:   "logs",
			Required: e.required,
		})
	}
	for i, e := range f.metricSinks {
		specs = append(specs, SinkSpec{
			Name:     sinkLabel(e.sink, i),
			Signal:   "metrics",
			Required: e.required,
		})
	}
	return specs
}

// WriteLogs fans out events to all configured log sinks (concurrently when >1).
func (f *Fanout) WriteLogs(ctx context.Context, events []model.LogEvent) DispatchResult {
	if len(events) == 0 || len(f.logSinks) == 0 {
		return DispatchResult{}
	}
	f.obsMu.RLock()
	obs := f.observer
	f.obsMu.RUnlock()

	outcomes := make([]DeliveryEvent, len(f.logSinks))
	var reqErrs, optErrs []error

	if len(f.logSinks) == 1 {
		e := f.logSinks[0]
		name := sinkLabel(e.sink, 0)
		start := time.Now()
		err := e.sink.WriteLogs(ctx, events)
		ev := DeliveryEvent{
			Sink:      name,
			Signal:    "logs",
			ItemCount: len(events),
			Duration:  time.Since(start),
			Required:  e.required,
			Err:       err,
		}
		if obs != nil {
			obs(ctx, ev)
		}
		if err != nil {
			wrapped := fmt.Errorf("log sink %s: %w", name, err)
			if e.required {
				return DispatchResult{RequiredErr: wrapped}
			}
			return DispatchResult{OptionalErr: wrapped}
		}
		return DispatchResult{}
	}

	var wg sync.WaitGroup
	wg.Add(len(f.logSinks))
	for i, e := range f.logSinks {
		go func(idx int, entry logSinkEntry) {
			defer wg.Done()
			name := sinkLabel(entry.sink, idx)
			start := time.Now()
			err := entry.sink.WriteLogs(ctx, events)
			outcomes[idx] = DeliveryEvent{
				Sink:      name,
				Signal:    "logs",
				ItemCount: len(events),
				Duration:  time.Since(start),
				Required:  entry.required,
				Err:       err,
			}
		}(i, e)
	}
	wg.Wait()

	for _, o := range outcomes {
		if obs != nil {
			obs(ctx, o)
		}
		if o.Err != nil {
			wrapped := fmt.Errorf("log sink %s: %w", o.Sink, o.Err)
			if o.Required {
				reqErrs = append(reqErrs, wrapped)
			} else {
				optErrs = append(optErrs, wrapped)
			}
		}
	}
	return DispatchResult{
		RequiredErr: errors.Join(reqErrs...),
		OptionalErr: errors.Join(optErrs...),
	}
}

// WriteMetrics fans out samples to all configured metric sinks, running remote
// push sinks before in-process SourceMetricSink counter mutations.
func (f *Fanout) WriteMetrics(ctx context.Context, samples []model.MetricSample) DispatchResult {
	if len(samples) == 0 || len(f.metricSinks) == 0 {
		return DispatchResult{}
	}
	return f.dispatchMetrics(ctx, "", samples)
}

// WriteSourceMetrics fans out source-scoped samples to all configured metric sinks.
// Remote push metric sinks run first; in-process SourceMetricSink targets run
// unconditionally for gauge-only batches and only when required remote metric
// sinks succeed for counter-bearing batches.
func (f *Fanout) WriteSourceMetrics(ctx context.Context, source string, samples []model.MetricSample) DispatchResult {
	if len(f.metricSinks) == 0 {
		return DispatchResult{}
	}
	if source == "" {
		return f.WriteMetrics(ctx, samples)
	}
	return f.dispatchMetrics(ctx, source, samples)
}

func (f *Fanout) dispatchMetrics(ctx context.Context, source string, samples []model.MetricSample) DispatchResult {
	f.obsMu.RLock()
	obs := f.observer
	f.obsMu.RUnlock()

	type indexedMetricEntry struct {
		idx   int
		entry metricSinkEntry
		sms   SourceMetricSink
	}

	var remote, local []indexedMetricEntry
	for i, e := range f.metricSinks {
		if sms, ok := e.sink.(SourceMetricSink); ok {
			local = append(local, indexedMetricEntry{idx: i, entry: e, sms: sms})
		} else {
			remote = append(remote, indexedMetricEntry{idx: i, entry: e})
		}
	}

	var reqErrs, optErrs []error

	// Phase 1: Execute remote push metric sinks when samples are present.
	if len(samples) > 0 && len(remote) > 0 {
		remoteOutcomes := make([]DeliveryEvent, len(remote))
		if len(remote) == 1 {
			re := remote[0]
			name := sinkLabel(re.entry.sink, re.idx)
			start := time.Now()
			err := re.entry.sink.WriteMetrics(ctx, samples)
			remoteOutcomes[0] = DeliveryEvent{
				Sink:      name,
				Signal:    "metrics",
				ItemCount: len(samples),
				Duration:  time.Since(start),
				Required:  re.entry.required,
				Err:       err,
			}
		} else {
			var wg sync.WaitGroup
			wg.Add(len(remote))
			for i, re := range remote {
				go func(pos int, item indexedMetricEntry) {
					defer wg.Done()
					name := sinkLabel(item.entry.sink, item.idx)
					start := time.Now()
					err := item.entry.sink.WriteMetrics(ctx, samples)
					remoteOutcomes[pos] = DeliveryEvent{
						Sink:      name,
						Signal:    "metrics",
						ItemCount: len(samples),
						Duration:  time.Since(start),
						Required:  item.entry.required,
						Err:       err,
					}
				}(i, re)
			}
			wg.Wait()
		}

		for _, o := range remoteOutcomes {
			if obs != nil {
				obs(ctx, o)
			}
			if o.Err != nil {
				wrapped := fmt.Errorf("metric sink %s: %w", o.Sink, o.Err)
				if o.Required {
					reqErrs = append(reqErrs, wrapped)
				} else {
					optErrs = append(optErrs, wrapped)
				}
			}
		}
	}

	remoteRequiredErr := errors.Join(reqErrs...)
	hasCounters := hasCounterSamples(samples)
	localApplied := false

	// Phase 2: Execute local in-process SourceMetricSink targets.
	// Gauge-only batches always update local gauges; counter-bearing batches
	// update local counters only when all required remote metric sinks succeeded.
	if len(local) > 0 && (!hasCounters || remoteRequiredErr == nil) {
		for _, le := range local {
			if source == "" && len(samples) == 0 {
				continue
			}
			name := sinkLabel(le.entry.sink, le.idx)
			start := time.Now()
			var err error
			if source != "" {
				err = le.sms.WriteSourceMetrics(ctx, source, samples)
			} else {
				err = le.sms.WriteMetrics(ctx, samples)
			}
			ev := DeliveryEvent{
				Sink:      name,
				Signal:    "metrics",
				ItemCount: len(samples),
				Duration:  time.Since(start),
				Required:  le.entry.required,
				Err:       err,
			}
			if obs != nil {
				obs(ctx, ev)
			}
			if err != nil {
				wrapped := fmt.Errorf("metric sink %s: %w", name, err)
				if le.entry.required {
					reqErrs = append(reqErrs, wrapped)
				} else {
					optErrs = append(optErrs, wrapped)
				}
			} else {
				localApplied = true
			}
		}
	}

	return DispatchResult{
		RequiredErr:  errors.Join(reqErrs...),
		OptionalErr:  errors.Join(optErrs...),
		LocalApplied: localApplied,
	}
}

func hasCounterSamples(samples []model.MetricSample) bool {
	for _, s := range samples {
		if s.Type == model.MetricCounter {
			return true
		}
	}
	return false
}

func sinkLabel(s any, idx int) string {
	if ns, ok := s.(namedSink); ok && ns.Name() != "" {
		return ns.Name()
	}
	return fmt.Sprintf("#%d", idx)
}
