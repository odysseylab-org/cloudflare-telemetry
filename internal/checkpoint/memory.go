package checkpoint

import (
	"context"
	"sync"
	"time"
)

// MemoryStore is a thread-safe in-memory checkpoint store.
type MemoryStore struct {
	mu    sync.RWMutex
	items map[string]time.Time
}

// NewMemoryStore creates an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		items: make(map[string]time.Time),
	}
}

func (s *MemoryStore) Get(_ context.Context, key string) (time.Time, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ts, ok := s.items[key]
	return ts, ok, nil
}

func (s *MemoryStore) Set(_ context.Context, key string, ts time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[key] = ts.UTC()
	return nil
}
