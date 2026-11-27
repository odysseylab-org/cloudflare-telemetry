package sources

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/cloudflare"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

type tunnelConnection struct {
	ID            string `json:"id"`
	ColoName      string `json:"colo_name"`
	ClientVersion string `json:"client_version"`
	OriginIP      string `json:"origin_ip"`
	OpenedAt      string `json:"opened_at"`
}

type tunnelRecord struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Status      string             `json:"status"`
	Connections []tunnelConnection `json:"connections"`
}

type tunnelsEnvelope struct {
	Success bool           `json:"success"`
	Result  []tunnelRecord `json:"result"`
}

type tunnelSnapshot struct {
	status    string
	connCount int
}

// TunnelStatusSource polls REST GET /accounts/{id}/cfd_tunnel?is_deleted=false,
// emitting tunnel health and connection gauges plus state-change log events.
type TunnelStatusSource struct {
	client    *cloudflare.Client
	accountID string
	cfg       config.IntervalSourceConfig
	logger    *slog.Logger
	now       func() time.Time

	mu          sync.Mutex
	prev        map[string]tunnelSnapshot
	pendingPrev map[string]tunnelSnapshot
}

func NewTunnelStatusSource(
	client *cloudflare.Client,
	accountID string,
	cfg config.IntervalSourceConfig,
	logger *slog.Logger,
) *TunnelStatusSource {
	if logger == nil {
		logger = slog.Default()
	}
	return &TunnelStatusSource{
		client:    client,
		accountID: accountID,
		cfg:       cfg,
		logger:    logger,
		now:       time.Now,
		prev:      make(map[string]tunnelSnapshot),
	}
}

func (s *TunnelStatusSource) Name() string            { return "tunnel_status" }
func (s *TunnelStatusSource) Interval() time.Duration { return s.cfg.Interval }

type tunnelConnMetricKey struct {
	tunnelName    string
	colo          string
	clientVersion string
}

func (s *TunnelStatusSource) Poll(ctx context.Context) ([]model.LogEvent, []model.MetricSample, error) {
	s.mu.Lock()
	s.pendingPrev = nil
	s.mu.Unlock()

	if s.accountID == "" {
		return nil, nil, nil
	}
	now := s.now().UTC()
	path := fmt.Sprintf("/accounts/%s/cfd_tunnel", url.PathEscape(s.accountID))
	q := url.Values{"is_deleted": {"false"}}

	var env tunnelsEnvelope
	if err := s.client.GetREST(ctx, path, q, &env); err != nil {
		return nil, nil, err
	}
	if !env.Success {
		return nil, nil, fmt.Errorf("cloudflare cfd_tunnel returned success=false")
	}

	var (
		events  []model.LogEvent
		metrics []model.MetricSample
		pending = make(map[string]tunnelSnapshot)
	)

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, t := range env.Result {
		up := 0.0
		if strings.EqualFold(t.Status, "healthy") {
			up = 1.0
		}
		metrics = append(metrics, model.MetricSample{
			Name: "cloudflare_tunnel_up",
			Help: "Whether the Cloudflare Tunnel is healthy (1) or not (0).",
			Type: model.MetricGauge,
			Labels: map[string]string{
				"account":     s.accountID,
				"tunnel_name": t.Name,
			},
			Value:     up,
			Timestamp: now,
		})

		connCounts := make(map[tunnelConnMetricKey]float64)
		for _, c := range t.Connections {
			mk := tunnelConnMetricKey{
				tunnelName:    t.Name,
				colo:          c.ColoName,
				clientVersion: c.ClientVersion,
			}
			connCounts[mk]++
		}
		for mk, v := range connCounts {
			metrics = append(metrics, model.MetricSample{
				Name: "cloudflare_tunnel_connections",
				Help: "Active Cloudflare Tunnel connector count by colo and client version.",
				Type: model.MetricGauge,
				Labels: map[string]string{
					"account":        s.accountID,
					"tunnel_name":    mk.tunnelName,
					"colo":           mk.colo,
					"client_version": mk.clientVersion,
				},
				Value:     v,
				Timestamp: now,
			})
		}

		cur := tunnelSnapshot{status: t.Status, connCount: len(t.Connections)}
		prev, existed := pending[t.ID]
		if !existed {
			prev, existed = s.prev[t.ID]
		}
		if !existed || prev != cur {
			pending[t.ID] = cur

			sev := "info"
			if up == 0 {
				sev = "warn"
			}
			attrs := map[string]any{
				"tunnel.id":          t.ID,
				"tunnel.name":        t.Name,
				"tunnel.status":      t.Status,
				"tunnel.connections": cur.connCount,
			}
			var msg string
			if !existed {
				msg = fmt.Sprintf("Tunnel %s discovered: status=%s connections=%d", t.Name, t.Status, cur.connCount)
			} else {
				attrs["tunnel.previous_status"] = prev.status
				attrs["tunnel.previous_connections"] = prev.connCount
				msg = fmt.Sprintf("Tunnel %s changed: status %s->%s connections %d->%d",
					t.Name, prev.status, cur.status, prev.connCount, cur.connCount)
			}
			events = append(events, model.LogEvent{
				Timestamp:  now,
				Dataset:    "tunnel",
				AccountID:  s.accountID,
				Severity:   sev,
				Message:    msg,
				Attributes: attrs,
			})
		}
	}

	s.pendingPrev = pending
	return events, metrics, nil
}

func (s *TunnelStatusSource) Commit(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, snap := range s.pendingPrev {
		s.prev[id] = snap
	}
	s.pendingPrev = nil
	return nil
}

func (s *TunnelStatusSource) Discard() {
	s.mu.Lock()
	s.pendingPrev = nil
	s.mu.Unlock()
}
