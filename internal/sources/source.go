package sources

import (
	"context"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/checkpoint"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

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

type pendingCheckpoint struct {
	key  string
	zone string
	ts   time.Time
}

// settledWindow computes a half-open settled polling window [from, to) that ends at
// now - lag truncated to trunc. If no prior watermark exists, from defaults to
// to - fallbackLookback. Returns ok=false when no new settled time has elapsed.
func settledWindow(
	ctx context.Context,
	store checkpoint.Store,
	key string,
	now time.Time,
	lag time.Duration,
	fallbackLookback time.Duration,
	trunc time.Duration,
) (from, to time.Time, ok bool) {
	to = now.UTC().Add(-lag)
	if trunc > 0 {
		to = to.Truncate(trunc)
	}
	if wm, found := store.Get(ctx, key); found {
		from = wm.UTC()
	} else {
		if fallbackLookback <= 0 {
			fallbackLookback = 2 * time.Minute
		}
		from = to.Add(-fallbackLookback)
	}
	if !from.Before(to) {
		return time.Time{}, time.Time{}, false
	}
	return from, to, true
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

func pruneSeen(seen map[string]time.Time, cutoff time.Time, maxSize int) {
	if len(seen) == 0 {
		return
	}
	for k, ts := range seen {
		if ts.Before(cutoff) {
			delete(seen, k)
		}
	}
	if len(seen) > maxSize {
		clear(seen)
	}
}
