package checkpoint

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
)

// Store persists per-source watermarks so polling resumes cleanly without gaps or duplicates.
type Store interface {
	Get(ctx context.Context, key string) (time.Time, bool)
	Set(ctx context.Context, key string, ts time.Time) error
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
		return NewLokiStore(cfg.LokiURL, cfg.LokiJob, logger)
	default:
		return nil, fmt.Errorf("unsupported checkpoint type %q", cfg.Type)
	}
}
