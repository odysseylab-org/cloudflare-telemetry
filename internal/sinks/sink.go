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
// so stateful sinks can clear gauge families omitted on a successful poll.
type SourceMetricSink interface {
	MetricSink
	WriteSourceMetrics(ctx context.Context, source string, samples []model.MetricSample) error
}

// DeliveryObserver is invoked after each per-sink log delivery attempt.
type DeliveryObserver func(sinkName string, eventCount int, duration time.Duration, err error)

type namedSink interface {
	Name() string
}

// Fanout dispatches log events and metric samples to all registered sinks,
// invoking every sink even if one fails and aggregating any errors.
type Fanout struct {
	logSinks    []LogSink
	metricSinks []MetricSink

	obsMu    sync.RWMutex
	observer DeliveryObserver
}

// NewFanout creates a Fanout dispatcher with the provided log and metric sinks.
func NewFanout(logSinks []LogSink, metricSinks []MetricSink) *Fanout {
	f := &Fanout{}
	for _, s := range logSinks {
		if s != nil {
			f.logSinks = append(f.logSinks, s)
		}
	}
	for _, s := range metricSinks {
		if s != nil {
			f.metricSinks = append(f.metricSinks, s)
		}
	}
	return f
}

// SetDeliveryObserver registers a callback invoked after each log sink delivery attempt.
func (f *Fanout) SetDeliveryObserver(fn DeliveryObserver) {
	f.obsMu.Lock()
	f.observer = fn
	f.obsMu.Unlock()
}

// AddLogSink appends a LogSink to the fanout dispatcher.
func (f *Fanout) AddLogSink(s LogSink) {
	if s != nil {
		f.logSinks = append(f.logSinks, s)
	}
}

// AddMetricSink appends a MetricSink to the fanout dispatcher.
func (f *Fanout) AddMetricSink(s MetricSink) {
	if s != nil {
		f.metricSinks = append(f.metricSinks, s)
	}
}

// WriteLogs fans out events to all configured log sinks (concurrently when >1) and returns all errors joined.
func (f *Fanout) WriteLogs(ctx context.Context, events []model.LogEvent) error {
	if len(events) == 0 || len(f.logSinks) == 0 {
		return nil
	}
	f.obsMu.RLock()
	obs := f.observer
	f.obsMu.RUnlock()

	if len(f.logSinks) == 1 {
		s := f.logSinks[0]
		name := sinkLabel(s, 0)
		start := time.Now()
		err := s.WriteLogs(ctx, events)
		dur := time.Since(start)
		if obs != nil {
			obs(name, len(events), dur, err)
		}
		if err != nil {
			return fmt.Errorf("log sink %s: %w", name, err)
		}
		return nil
	}

	type sinkOutcome struct {
		name string
		dur  time.Duration
		err  error
	}
	outcomes := make([]sinkOutcome, len(f.logSinks))
	errs := make([]error, len(f.logSinks))
	var wg sync.WaitGroup
	wg.Add(len(f.logSinks))
	for i, s := range f.logSinks {
		go func(idx int, sink LogSink) {
			defer wg.Done()
			name := sinkLabel(sink, idx)
			start := time.Now()
			err := sink.WriteLogs(ctx, events)
			outcomes[idx] = sinkOutcome{name: name, dur: time.Since(start), err: err}
			if err != nil {
				errs[idx] = fmt.Errorf("log sink %s: %w", name, err)
			}
		}(i, s)
	}
	wg.Wait()
	if obs != nil {
		for _, o := range outcomes {
			obs(o.name, len(events), o.dur, o.err)
		}
	}
	return errors.Join(errs...)
}

// WriteMetrics fans out samples to all configured metric sinks (concurrently when >1) and returns all errors joined.
func (f *Fanout) WriteMetrics(ctx context.Context, samples []model.MetricSample) error {
	if len(samples) == 0 || len(f.metricSinks) == 0 {
		return nil
	}
	if len(f.metricSinks) == 1 {
		if err := f.metricSinks[0].WriteMetrics(ctx, samples); err != nil {
			return fmt.Errorf("metric sink %s: %w", sinkLabel(f.metricSinks[0], 0), err)
		}
		return nil
	}
	errs := make([]error, len(f.metricSinks))
	var wg sync.WaitGroup
	wg.Add(len(f.metricSinks))
	for i, s := range f.metricSinks {
		go func(idx int, sink MetricSink) {
			defer wg.Done()
			if err := sink.WriteMetrics(ctx, samples); err != nil {
				errs[idx] = fmt.Errorf("metric sink %s: %w", sinkLabel(sink, idx), err)
			}
		}(i, s)
	}
	wg.Wait()
	return errors.Join(errs...)
}

// WriteSourceMetrics fans out source-scoped samples to all configured metric sinks.
// Sinks implementing SourceMetricSink are always called (even with zero samples)
// so they can clear stale gauge families previously emitted by source.
func (f *Fanout) WriteSourceMetrics(ctx context.Context, source string, samples []model.MetricSample) error {
	if len(f.metricSinks) == 0 {
		return nil
	}
	if source == "" {
		return f.WriteMetrics(ctx, samples)
	}
	if len(f.metricSinks) == 1 {
		s := f.metricSinks[0]
		if sms, ok := s.(SourceMetricSink); ok {
			if err := sms.WriteSourceMetrics(ctx, source, samples); err != nil {
				return fmt.Errorf("metric sink %s: %w", sinkLabel(s, 0), err)
			}
			return nil
		}
		if len(samples) > 0 {
			if err := s.WriteMetrics(ctx, samples); err != nil {
				return fmt.Errorf("metric sink %s: %w", sinkLabel(s, 0), err)
			}
		}
		return nil
	}
	errs := make([]error, len(f.metricSinks))
	var wg sync.WaitGroup
	wg.Add(len(f.metricSinks))
	for i, s := range f.metricSinks {
		go func(idx int, sink MetricSink) {
			defer wg.Done()
			if sms, ok := sink.(SourceMetricSink); ok {
				if err := sms.WriteSourceMetrics(ctx, source, samples); err != nil {
					errs[idx] = fmt.Errorf("metric sink %s: %w", sinkLabel(sink, idx), err)
				}
				return
			}
			if len(samples) > 0 {
				if err := sink.WriteMetrics(ctx, samples); err != nil {
					errs[idx] = fmt.Errorf("metric sink %s: %w", sinkLabel(sink, idx), err)
				}
			}
		}(i, s)
	}
	wg.Wait()
	return errors.Join(errs...)
}

func sinkLabel(s any, idx int) string {
	if ns, ok := s.(namedSink); ok && ns.Name() != "" {
		return ns.Name()
	}
	return fmt.Sprintf("#%d", idx)
}
