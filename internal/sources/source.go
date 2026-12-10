package sources

import (
	"context"
	"sort"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

const (
	maxEventPages    = 10
	maxEventsPerPoll = 10000

	defaultCapMaxDuration  = 24 * time.Hour
	defaultCapNotOlderThan = 24 * time.Hour
	defaultSafetyMargin    = 60 * time.Second
)

// LossObserver records bounded lossy-boundary events (truncated, window_clamped,
// host_overflow, dedupe_evict).
type LossObserver func(source, reason string, n float64)

// Source polls a Cloudflare REST or GraphQL dataset and returns normalized log events
// and metric samples.
type Source interface {
	Name() string
	Interval() time.Duration
	Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error)
}

// Committer is optionally implemented by sources that stage checkpoint,
// deduplication, and state transitions during Poll and commit them only
// after sink writes succeed.
type Committer interface {
	Commit(ctx context.Context) error
	Discard()
}

// MetricHostCommitter is optionally implemented by sources with a bounded host
// allow-list so the runner can lock staged host admissions once metrics have
// been dispatched to metric sinks (preserving cardinality bounds even when a
// sibling sink fails and checkpoints/dedupe are rolled back via Discard).
type MetricHostCommitter interface {
	CommitHosts()
}

// WindowBounds describes Cloudflare GraphQL query span and retention bounds for a dataset.
type WindowBounds struct {
	MaxDuration  time.Duration
	NotOlderThan time.Duration
	SafetyMargin time.Duration
}

// WindowResult holds the resolved polling window [From, To) and any clamping/slicing metadata.
type WindowResult struct {
	From    time.Time
	To      time.Time
	OK      bool
	Clamped bool
	Skipped time.Duration
	Sliced  bool
}

type pendingCheckpoint struct {
	key  string
	zone string
	ts   time.Time
}

func defaultWindowBounds() WindowBounds {
	return WindowBounds{
		MaxDuration:  defaultCapMaxDuration,
		NotOlderThan: defaultCapNotOlderThan,
		SafetyMargin: defaultSafetyMargin,
	}
}

func windowBoundsFromCap(cap *cloudflare.DatasetCapability) WindowBounds {
	b := defaultWindowBounds()
	if cap != nil {
		if cap.MaxDuration > 0 {
			b.MaxDuration = time.Duration(cap.MaxDuration) * time.Second
		}
		if cap.NotOlderThan > 0 {
			b.NotOlderThan = time.Duration(cap.NotOlderThan) * time.Second
		}
	}
	return b
}

func normalizeBounds(b WindowBounds) WindowBounds {
	if b.MaxDuration <= 0 {
		b.MaxDuration = defaultCapMaxDuration
	}
	if b.NotOlderThan <= 0 {
		b.NotOlderThan = defaultCapNotOlderThan
	}
	if b.SafetyMargin < 0 {
		b.SafetyMargin = 0
	} else if b.SafetyMargin == 0 {
		b.SafetyMargin = defaultSafetyMargin
	}
	return b
}

func retentionFloor(now time.Time, b WindowBounds) time.Time {
	b = normalizeBounds(b)
	span := b.NotOlderThan
	if b.NotOlderThan > b.SafetyMargin {
		span = b.NotOlderThan - b.SafetyMargin
	}
	return now.UTC().Add(-span)
}

func alignCeil(t time.Time, trunc time.Duration) time.Time {
	if trunc <= 0 {
		return t
	}
	floored := t.Truncate(trunc)
	if floored.Before(t) {
		return floored.Add(trunc)
	}
	return floored
}

// settledWindow computes a half-open settled polling window [from, to) ending at
// now - lag truncated to trunc, respecting probed retention (NotOlderThan) and
// query-span (MaxDuration) bounds while propagating checkpoint Store.Get errors.
func settledWindow(
	ctx context.Context,
	store checkpoint.Store,
	key string,
	now time.Time,
	lag time.Duration,
	fallbackLookback time.Duration,
	trunc time.Duration,
	bounds WindowBounds,
) (WindowResult, error) {
	b := normalizeBounds(bounds)
	nowUTC := now.UTC()
	to := nowUTC.Add(-lag)
	if trunc > 0 {
		to = to.Truncate(trunc)
	}

	wm, found, err := store.Get(ctx, key)
	if err != nil {
		return WindowResult{}, err
	}

	floor := alignCeil(retentionFloor(nowUTC, b), trunc)

	var (
		from    time.Time
		clamped bool
		skipped time.Duration
	)
	if found {
		from = wm.UTC()
		if from.Before(floor) {
			clamped = true
			skipped = floor.Sub(from)
			from = floor
		}
	} else {
		if fallbackLookback <= 0 {
			fallbackLookback = 2 * time.Minute
		}
		from = to.Add(-fallbackLookback)
		// Cap cold-start lookbacks silently within retention bounds.
		if from.Before(floor) {
			from = floor
		}
	}
	if trunc > 0 {
		from = from.Truncate(trunc)
	}

	var sliced bool
	if to.Sub(from) > b.MaxDuration {
		slicedTo := from.Add(b.MaxDuration)
		if trunc > 0 {
			slicedTo = slicedTo.Truncate(trunc)
		}
		if slicedTo.After(from) {
			to = slicedTo
			sliced = true
		}
	}

	if !from.Before(to) {
		return WindowResult{OK: false}, nil
	}
	return WindowResult{
		From:    from,
		To:      to,
		OK:      true,
		Clamped: clamped,
		Skipped: skipped,
		Sliced:  sliced,
	}, nil
}

func parseTime(raw string, fallback time.Time) time.Time {
	if raw == "" {
		return fallback.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC()
	}
	return fallback.UTC()
}

func boolLabel(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// pruneSeen deletes entries older than cutoff and, if len(seen) still exceeds
// maxSize, evicts the oldest entries by stored event timestamp down to 75% capacity.
// Returns the number of entries evicted due to capacity overflow.
func pruneSeen(seen map[string]time.Time, cutoff time.Time, maxSize int) int {
	if len(seen) == 0 {
		return 0
	}
	for k, ts := range seen {
		if ts.Before(cutoff) {
			delete(seen, k)
		}
	}
	if maxSize <= 0 || len(seen) <= maxSize {
		return 0
	}

	target := (maxSize * 3) / 4
	toEvict := len(seen) - target
	if toEvict > len(seen) {
		toEvict = len(seen)
	}
	if toEvict <= 0 {
		return 0
	}

	type seenEntry struct {
		key string
		ts  time.Time
	}
	entries := make([]seenEntry, 0, len(seen))
	for k, ts := range seen {
		entries = append(entries, seenEntry{key: k, ts: ts})
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].ts.Equal(entries[j].ts) {
			return entries[i].ts.Before(entries[j].ts)
		}
		return entries[i].key < entries[j].key
	})
	for i := 0; i < toEvict; i++ {
		delete(seen, entries[i].key)
	}
	return toEvict
}
