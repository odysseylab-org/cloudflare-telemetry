package checkpoint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// FileStore persists checkpoints as an atomically-written JSON file (temp file + fsync + rename).
// In-memory state is mutated only after the atomic rename succeeds.
type FileStore struct {
	mu      sync.RWMutex
	writeMu sync.Mutex
	path    string
	items   map[string]time.Time
}

// NewFileStore loads an existing checkpoint file if present, or initializes an empty store.
func NewFileStore(path string) (*FileStore, error) {
	if path == "" {
		return nil, errors.New("checkpoint file path is required")
	}
	fs := &FileStore{
		path:  path,
		items: make(map[string]time.Time),
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fs, nil
		}
		return nil, fmt.Errorf("read checkpoint file %s: %w", path, err)
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &fs.items); err != nil {
			return nil, fmt.Errorf("parse checkpoint file %s: %w", path, err)
		}
		for k, v := range fs.items {
			fs.items[k] = v.UTC()
		}
	}
	return fs, nil
}

func (s *FileStore) Get(_ context.Context, key string) (time.Time, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ts, ok := s.items[key]
	return ts, ok, nil
}

func (s *FileStore) Set(ctx context.Context, key string, ts time.Time) error {
	return s.SetBatch(ctx, map[string]time.Time{key: ts})
}

// SetBatch persists all updates in a single atomic marshal + fsync + rename,
// mutating s.items only after the rename succeeds.
func (s *FileStore) SetBatch(_ context.Context, updates map[string]time.Time) error {
	if len(updates) == 0 {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.RLock()
	next := make(map[string]time.Time, len(s.items)+len(updates))
	for k, v := range s.items {
		next[k] = v
	}
	s.mu.RUnlock()

	for k, v := range updates {
		next[k] = v.UTC()
	}

	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal checkpoints: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create checkpoint dir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".checkpoint-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp checkpoint file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp checkpoint file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp checkpoint file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp checkpoint file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("rename checkpoint file: %w", err)
	}
	cleanup = false
	s.mu.Lock()
	s.items = next
	s.mu.Unlock()
	return nil
}
