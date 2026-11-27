package sources

import (
	"sort"
	"sync"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
)

const overflowHostLabel = "_other_"

type hostCandidate struct {
	host  string
	count float64
}

// hostLimiter bounds distinct http_host label values admitted over the process
// lifetime to maxHosts, folding excess hosts into overflowHostLabel ("_other_").
// Admissions can be staged per poll (StageResolve) and finalized on Commit so
// failed sink writes do not consume cardinality slots.
type hostLimiter struct {
	mu       sync.Mutex
	maxHosts int
	admitted map[string]struct{}
	pending  map[string]struct{}
}

func newHostLimiter(maxHosts int) *hostLimiter {
	if maxHosts <= 0 {
		maxHosts = config.DefaultMaxHosts
	}
	return &hostLimiter{
		maxHosts: maxHosts,
		admitted: make(map[string]struct{}, maxHosts),
	}
}

// Admit permanently admits top-ranked hosts from counts up to maxHosts.
func (l *hostLimiter) Admit(counts map[string]float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stageLocked(counts)
	l.commitLocked()
}

// Map returns host if it has been admitted (or _other_ otherwise).
func (l *hostLimiter) Map(host string) string {
	if host == overflowHostLabel {
		return overflowHostLabel
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.admitted[host]; ok {
		return host
	}
	return overflowHostLabel
}

// ResolveAll admits top-ranked hosts immediately and returns rawHost -> mappedHost.
func (l *hostLimiter) ResolveAll(counts map[string]float64) map[string]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stageLocked(counts)
	l.commitLocked()
	return l.mapLocked(counts)
}

// StageResolve stages candidate host admissions for the current poll without
// mutating the committed allow-set until Commit is called.
func (l *hostLimiter) StageResolve(counts map[string]float64) map[string]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stageLocked(counts)
	return l.mapLocked(counts)
}

// Commit promotes staged host admissions into the lifetime allow-set.
func (l *hostLimiter) Commit() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.commitLocked()
}

// Discard clears staged host admissions from an uncommitted poll.
func (l *hostLimiter) Discard() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending = nil
}

func (l *hostLimiter) stageLocked(counts map[string]float64) {
	l.pending = nil
	remaining := l.maxHosts - len(l.admitted)
	if remaining <= 0 || len(counts) == 0 {
		return
	}

	candidates := make([]hostCandidate, 0, len(counts))
	for host, count := range counts {
		if host == overflowHostLabel {
			continue
		}
		if _, ok := l.admitted[host]; ok {
			continue
		}
		candidates = append(candidates, hostCandidate{host: host, count: count})
	}
	if len(candidates) == 0 {
		return
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].count != candidates[j].count {
			return candidates[i].count > candidates[j].count
		}
		return candidates[i].host < candidates[j].host
	})

	if len(candidates) > remaining {
		candidates = candidates[:remaining]
	}
	l.pending = make(map[string]struct{}, len(candidates))
	for _, c := range candidates {
		l.pending[c.host] = struct{}{}
	}
}

func (l *hostLimiter) commitLocked() {
	for host := range l.pending {
		if len(l.admitted) >= l.maxHosts {
			break
		}
		l.admitted[host] = struct{}{}
	}
	l.pending = nil
}

func (l *hostLimiter) mapLocked(counts map[string]float64) map[string]string {
	res := make(map[string]string, len(counts))
	for host := range counts {
		if host == overflowHostLabel {
			res[host] = overflowHostLabel
			continue
		}
		if _, ok := l.admitted[host]; ok {
			res[host] = host
			continue
		}
		if _, ok := l.pending[host]; ok {
			res[host] = host
			continue
		}
		res[host] = overflowHostLabel
	}
	return res
}
