package sinks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

// StdoutSink writes normalized LogEvents as newline-delimited JSON (NDJSON).
// Thread-safe with an injectable io.Writer for testing.
type StdoutSink struct {
	mu sync.Mutex
	w  io.Writer
}

// NewStdoutSink creates an NDJSON writer targeting w (defaults to os.Stdout if nil).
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

// WriteLogs encodes events to a local buffer outside the lock, then issues a single locked write.
func (s *StdoutSink) WriteLogs(ctx context.Context, events []model.LogEvent) error {
	if len(events) == 0 {
		return nil
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, ev := range events {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := enc.Encode(ev); err != nil {
			return fmt.Errorf("marshal log event: %w", err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.w.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("write ndjson: %w", err)
	}
	return nil
}
