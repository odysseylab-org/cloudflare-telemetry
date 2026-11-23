package sinks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

// StdoutSink writes normalized LogEvents as newline-delimited JSON (NDJSON).
type StdoutSink struct {
	mu sync.Mutex
	w  io.Writer
}

// NewStdoutSink creates a thread-safe NDJSON LogSink.
// If w is nil, os.Stdout is used.
func NewStdoutSink(w io.Writer) *StdoutSink {
	if w == nil {
		w = os.Stdout
	}
	return &StdoutSink{w: w}
}

// Name returns the sink identifier.
func (s *StdoutSink) Name() string {
	return "stdout"
}

// WriteLogs encodes each LogEvent as a single JSON line.
func (s *StdoutSink) WriteLogs(ctx context.Context, events []model.LogEvent) error {
	if len(events) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, ev := range events {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("marshal log event: %w", err)
		}
		raw = append(raw, '\n')
		if _, err := s.w.Write(raw); err != nil {
			return fmt.Errorf("write ndjson: %w", err)
		}
	}
	return nil
}
