package sinks

import (
	"context"
	"errors"
	"fmt"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

// LogSink receives normalized Cloudflare log events.
type LogSink interface {
	WriteLogs(ctx context.Context, events []model.LogEvent) error
}

// MetricSink receives normalized Cloudflare metric samples.
type MetricSink interface {
	WriteMetrics(ctx context.Context, samples []model.MetricSample) error
}

type namedSink interface {
	Name() string
}

// Fanout dispatches log events and metric samples to all registered sinks,
// invoking every sink even if one fails and aggregating any errors.
type Fanout struct {
	logSinks    []LogSink
	metricSinks []MetricSink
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

// WriteLogs fans out events to all configured log sinks and returns all errors joined.
func (f *Fanout) WriteLogs(ctx context.Context, events []model.LogEvent) error {
	if len(events) == 0 || len(f.logSinks) == 0 {
		return nil
	}
	var errs []error
	for i, s := range f.logSinks {
		if err := s.WriteLogs(ctx, events); err != nil {
			errs = append(errs, fmt.Errorf("log sink %s: %w", sinkLabel(s, i), err))
		}
	}
	return errors.Join(errs...)
}

// WriteMetrics fans out samples to all configured metric sinks and returns all errors joined.
func (f *Fanout) WriteMetrics(ctx context.Context, samples []model.MetricSample) error {
	if len(samples) == 0 || len(f.metricSinks) == 0 {
		return nil
	}
	var errs []error
	for i, s := range f.metricSinks {
		if err := s.WriteMetrics(ctx, samples); err != nil {
			errs = append(errs, fmt.Errorf("metric sink %s: %w", sinkLabel(s, i), err))
		}
	}
	return errors.Join(errs...)
}

func sinkLabel(s any, idx int) string {
	if ns, ok := s.(namedSink); ok && ns.Name() != "" {
		return ns.Name()
	}
	return fmt.Sprintf("#%d", idx)
}
