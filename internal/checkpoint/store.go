package checkpoint

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
)

// Store persists per-source watermarks so polling resumes cleanly without gaps or duplicates.
type Store interface {
	Get(ctx context.Context, key string) (time.Time, bool, error)
	Set(ctx context.Context, key string, ts time.Time) error
}

// BatchStore is an optional extension implemented by stores that can persist
// multiple checkpoint updates atomically in a single I/O operation (e.g. one fsync).
type BatchStore interface {
	SetBatch(ctx context.Context, updates map[string]time.Time) error
}

// SetMany persists multiple checkpoint updates using SetBatch when supported,
// falling back to sequential Set calls and aggregating any errors via errors.Join.
func SetMany(ctx context.Context, store Store, updates map[string]time.Time) error {
	if store == nil || len(updates) == 0 {
		return nil
	}
	if bs, ok := store.(BatchStore); ok {
		return bs.SetBatch(ctx, updates)
	}
	var errs []error
	for k, ts := range updates {
		if err := store.Set(ctx, k, ts); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// NewStore constructs a checkpoint Store according to cfg.Type (memory, file, or loki).
func NewStore(cfg config.CheckpointConfig, logger *slog.Logger) (Store, error) {
	if logger == nil {
		logger = slog.Default()
	}
	switch cfg.Type {
	case "", "memory":
		return NewMemoryStore(), nil
	case "file":
		return NewFileStore(cfg.FilePath)
	case "loki":
		ls, err := NewLokiStore(cfg.LokiURL, cfg.LokiJob, logger)
		if err != nil {
			return nil, err
		}
		ls.SetTenantID(cfg.LokiTenantID)
		ls.SetHeaders(cfg.LokiHeaders)
		ls.SetMaxLookback(cfg.LokiMaxLookback)
		return ls, nil
	default:
		return nil, fmt.Errorf("unsupported checkpoint type %q", cfg.Type)
	}
}
