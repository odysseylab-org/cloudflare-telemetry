package sources

import (
	"log/slog"
	"sort"
	"sync"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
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
	mu               sync.Mutex
	maxHosts         int
	logger           *slog.Logger
	admitted         map[string]struct{}
	pending          map[string]struct{}
	pendingOverflow  float64
	pendingSaturated bool
	saturationWarned bool
}

func newHostLimiter(maxHosts int, allowHosts []string, logger *slog.Logger) *hostLimiter {
	if maxHosts <= 0 {
		maxHosts = config.DefaultMaxHosts
	}
	if logger == nil {
		logger = slog.Default()
	}
	admitted := make(map[string]struct{}, maxHosts)
	for _, raw := range allowHosts {
		h := model.CanonicalizeHTTPHost(raw)
		if h == "" || h == overflowHostLabel {
			continue
		}
		if len(admitted) >= maxHosts {
			break
		}
		admitted[h] = struct{}{}
	}
	return &hostLimiter{
		maxHosts: maxHosts,
		logger:   logger,
		admitted: admitted,
	}
}

// Admit permanently admits top-ranked hosts from counts up to maxHosts.
func (l *hostLimiter) Admit(counts map[string]float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stageLocked(counts)
	l.commitLocked()
}

// Map returns host if it has been admitted (empty stays empty; excess maps to _other_).
func (l *hostLimiter) Map(host string) string {
	if host == "" {
		return ""
	}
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

// Commit promotes staged host admissions into the lifetime allow-set, logs a
// once-per-saturation warning if the cap is reached, and returns the number of
// overflow events folded into _other_ during the committed poll.
func (l *hostLimiter) Commit() float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.commitLocked()
}

// Discard clears staged host admissions from an uncommitted poll.
func (l *hostLimiter) Discard() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending = nil
	l.pendingOverflow = 0
	l.pendingSaturated = false
}

func (l *hostLimiter) stageLocked(counts map[string]float64) {
	l.pending = nil
	l.pendingOverflow = 0
	l.pendingSaturated = false
	if len(counts) == 0 {
		return
	}

	remaining := l.maxHosts - len(l.admitted)
	candidates := make([]hostCandidate, 0, len(counts))
	for host, count := range counts {
		if host == "" || host == overflowHostLabel {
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

	admitCount := remaining
	if admitCount < 0 {
		admitCount = 0
	}
	if admitCount > len(candidates) {
		admitCount = len(candidates)
	}
	if admitCount > 0 {
		l.pending = make(map[string]struct{}, admitCount)
		for _, c := range candidates[:admitCount] {
			l.pending[c.host] = struct{}{}
		}
	}
	if len(candidates) > admitCount {
		l.pendingSaturated = true
		for _, c := range candidates[admitCount:] {
			l.pendingOverflow += c.count
		}
	}
}

func (l *hostLimiter) commitLocked() float64 {
	for host := range l.pending {
		if len(l.admitted) >= l.maxHosts {
			break
		}
		l.admitted[host] = struct{}{}
	}
	overflow := l.pendingOverflow
	saturated := l.pendingSaturated
	l.pending = nil
	l.pendingOverflow = 0
	l.pendingSaturated = false

	if saturated && !l.saturationWarned {
		l.saturationWarned = true
		l.logger.Warn("http_host cardinality cap reached; excess hosts will fold into _other_",
			"max_hosts", l.maxHosts, "admitted", len(l.admitted))
	}
	return overflow
}

func (l *hostLimiter) mapLocked(counts map[string]float64) map[string]string {
	res := make(map[string]string, len(counts))
	for host := range counts {
		if host == "" {
			res[host] = ""
			continue
		}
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
