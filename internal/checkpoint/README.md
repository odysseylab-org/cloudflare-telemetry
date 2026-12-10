# internal/checkpoint

## Overview

Package `checkpoint` provides error-aware watermark persistence (`Store` and optional `BatchStore` interfaces, `NewStore` factory, and `SetMany` helper) backed by `MemoryStore`, atomically persisted `FileStore` (`checkpoints.json`), or stateless `LokiStore` built on `internal/httpclient`.

## Interface

- `type Store interface`: `Get(ctx context.Context, key string) (time.Time, bool, error)` and `Set(ctx context.Context, key string, ts time.Time) error` `[store.go:Store]`.
- `type BatchStore interface`: `SetBatch(ctx context.Context, updates map[string]time.Time) error` `[store.go:BatchStore]`.
- `func SetMany(ctx, store, updates) error`: Uses `BatchStore.SetBatch` when supported, otherwise aggregates sequential `Set` errors via `errors.Join` `[store.go:SetMany]`.
- `func NewStore(cfg config.CheckpointConfig, logger *slog.Logger) (Store, error)`: Constructs `MemoryStore`, `FileStore`, or `LokiStore` (wiring `LokiTenantID`, `LokiHeaders`, and `LokiMaxLookback`) `[store.go:NewStore]`.
- `type LokiStore struct`: Exposes `SetRedactor`, `SetHeaders`, `SetTenantID`, `SetMaxLookback`, `SetZoneNames`, and `SetOpObserver` `[loki.go:LokiStore]`.

## Invariants

- `FileStore` preserves the flat `map[string]time.Time` JSON schema keyed by `<dataset>:<zoneID>` via temp-file + `Sync` + atomic `Rename`.
- `LokiStore.Get` returns errors on transport/5xx/timeout failures without marking `probed[key] = true`, preventing 24-hour backfill storms.
- `LokiStore` filters by `zone="<zoneName>"` only when `scope` resolves in `zoneNames` (`zoneID -> zoneName`); account-scoped keys omit `zone=`.
- `LokiStore` clamps and deduplicates progressive lookbacks (`[24h, 7d, 30d]`) by `maxLookback` and degrades gracefully on Loki range-limit HTTP 400 responses (retrying once at `1h` if step 0 fails).

## Side Effects

- `FileStore.SetBatch` writes and atomically renames the checkpoint JSON file on disk.
- `LokiStore.Get` issues bounded-retry HTTP `GET /loki/api/v1/query_range` requests via `internal/httpclient`.

## Verification

- Run: `go test -race -count=1 ./internal/checkpoint`
