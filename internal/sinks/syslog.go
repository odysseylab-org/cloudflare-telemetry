package sinks

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/odysseylab-org/cloudflare-telemetry/internal/config"
	"github.com/odysseylab-org/cloudflare-telemetry/internal/model"
)

const (
	syslogFacilityLocal0   = 16
	syslogDialTimeout      = 10 * time.Second
	syslogWriteTimeout     = 10 * time.Second
	maxUDPSyslogBytes      = 60 << 10
	maxTCPSyslogChunkBytes = 256 << 10
)

// SyslogSink streams normalized Cloudflare log events over RFC5424 syslog
// (UDP, TCP, or TCP+TLS) in IBM QRadar LEEF 2.0, CEF:0, or JSON format.
type SyslogSink struct {
	network               string
	address               string
	format                string
	tag                   string
	hostname              string
	tlsInsecureSkipVerify bool

	mu      sync.Mutex
	version string
	conn    net.Conn
}

// NewSyslogSink validates configuration and creates a SyslogSink.
func NewSyslogSink(cfg config.SyslogSinkConfig) (*SyslogSink, error) {
	addr := strings.TrimSpace(cfg.Address)
	if addr == "" {
		return nil, errors.New("syslog address is required")
	}

	network := strings.ToLower(strings.TrimSpace(cfg.Network))
	if network == "" {
		network = "tcp"
	}
	switch network {
	case "udp", "tcp", "tcp+tls":
	default:
		return nil, fmt.Errorf("unsupported syslog network %q (use udp, tcp, or tcp+tls)", network)
	}

	format := strings.ToLower(strings.TrimSpace(cfg.Format))
	if format == "" {
		format = "leef"
	}
	switch format {
	case "leef", "cef", "json":
	default:
		return nil, fmt.Errorf("unsupported syslog format %q (use leef, cef, or json)", format)
	}

	tag := strings.TrimSpace(cfg.Tag)
	if tag == "" {
		tag = "cloudflare-telemetry"
	}

	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "cloudflare-telemetry"
	}

	return &SyslogSink{
		network:               network,
		address:               addr,
		format:                format,
		tag:                   tag,
		hostname:              hostname,
		tlsInsecureSkipVerify: cfg.TLSInsecureSkipVerify,
		version:               "dev",
	}, nil
}

// SetVersion configures the collector version emitted in LEEF 2.0 and CEF:0 headers.
func (s *SyslogSink) SetVersion(version string) {
	v := strings.TrimSpace(version)
	if v == "" {
		return
	}
	s.mu.Lock()
	s.version = v
	s.mu.Unlock()
}

func (s *SyslogSink) currentVersion() string {
	s.mu.Lock()
	v := s.version
	s.mu.Unlock()
	if v == "" {
		return "dev"
	}
	return v
}

// Name returns the sink identifier.
func (s *SyslogSink) Name() string {
	return "syslog"
}

// Close closes any active syslog socket.
func (s *SyslogSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	return err
}

// WriteLogs formats all LogEvents outside the lock and sends them as RFC5424 syslog
// frames (batched into a single write for tcp/tcp+tls, per-datagram capped at 60 KiB for udp),
// automatically reconnecting once on transient write errors.
func (s *SyslogSink) WriteLogs(ctx context.Context, events []model.LogEvent) error {
	if len(events) == 0 {
		return nil
	}

	ver := s.currentVersion()
	frames := make([][]byte, 0, len(events))
	for _, ev := range events {
		if err := ctx.Err(); err != nil {
			return err
		}
		frame, err := s.formatRFC5424(ev, ver)
		if err != nil {
			return fmt.Errorf("format syslog event: %w", err)
		}
		if s.network == "udp" && len(frame) > maxUDPSyslogBytes {
			suffix := []byte("...[truncated]\n")
			truncated := make([]byte, maxUDPSyslogBytes)
			copy(truncated, frame[:maxUDPSyslogBytes-len(suffix)])
			copy(truncated[maxUDPSyslogBytes-len(suffix):], suffix)
			frame = truncated
		}
		frames = append(frames, frame)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.network == "udp" {
		for _, frame := range frames {
			if err := s.writeFrameLocked(ctx, frame); err != nil {
				return err
			}
		}
		return nil
	}

	// Chunk TCP/TLS writes to <= 256 KiB so paginated bursts do not time out mid-write.
	chunks := sliceBatches(frames, len(frames), maxTCPSyslogChunkBytes, func(frame []byte) int {
		return len(frame)
	})
	for _, chunk := range chunks {
		chunkBytes := 0
		for _, f := range chunk {
			chunkBytes += len(f)
		}
		batch := make([]byte, 0, chunkBytes)
		for _, f := range chunk {
			batch = append(batch, f...)
		}
		if err := s.writeFrameLocked(ctx, batch); err != nil {
			return err
		}
	}
	return nil
}

func (s *SyslogSink) writeFrameLocked(ctx context.Context, frame []byte) error {
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.conn == nil {
			conn, err := s.dial(ctx)
			if err != nil {
				return fmt.Errorf("syslog dial %s (%s): %w", s.address, s.network, err)
			}
			s.conn = conn
		}

		deadline := time.Now().Add(syslogWriteTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = s.conn.SetWriteDeadline(deadline)

		_, err := s.conn.Write(frame)
		if err == nil {
			return nil
		}

		_ = s.conn.Close()
		s.conn = nil
		if attempt == 1 {
			return fmt.Errorf("syslog write %s: %w", s.address, err)
		}
	}
	return nil
}

func (s *SyslogSink) dial(ctx context.Context) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: syslogDialTimeout}
	switch s.network {
	case "tcp+tls":
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config: &tls.Config{
				InsecureSkipVerify: s.tlsInsecureSkipVerify, //nolint:gosec // user-configurable for self-signed SIEM certs
				MinVersion:         tls.VersionTLS12,
			},
		}
		return tlsDialer.DialContext(ctx, "tcp", s.address)
	default:
		return dialer.DialContext(ctx, s.network, s.address)
	}
}

func (s *SyslogSink) formatRFC5424(ev model.LogEvent, version string) ([]byte, error) {
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}

	pri := syslogFacilityLocal0*8 + mapSyslogSeverity(ev.Severity)

	var (
		payload string
		err     error
	)
	switch s.format {
	case "leef":
		payload = formatLEEF(ev, ts, version)
	case "cef":
		payload = formatCEF(ev, ts, version)
	case "json":
		raw, mErr := json.Marshal(ev)
		if mErr != nil {
			return nil, mErr
		}
		payload = string(raw)
	default:
		err = fmt.Errorf("unsupported format %q", s.format)
	}
	if err != nil {
		return nil, err
	}

	// RFC5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG\n
	line := fmt.Sprintf("<%d>1 %s %s %s - - - %s\n",
		pri,
		ts.Format(time.RFC3339Nano),
		s.hostname,
		s.tag,
		payload,
	)
	return []byte(line), nil
}

func mapSyslogSeverity(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "fatal", "critical":
		return 2
	case "error", "err":
		return 3
	case "warn", "warning":
		return 4
	case "debug", "trace":
		return 7
	default:
		return 6 // informational
	}
}

func mapCEFSeverity(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "fatal", "critical":
		return 9
	case "error", "err":
		return 7
	case "warn", "warning":
		return 5
	case "debug", "trace":
		return 1
	default:
		return 3
	}
}

// formatLEEF encodes an IBM QRadar LEEF 2.0 payload with tab-delimited key=value fields.
func formatLEEF(ev model.LogEvent, ts time.Time, version string) string {
	eventID := ev.Dataset
	if eventID == "" {
		eventID = "cloudflare"
	}
	if action := attrString(ev.Attributes, "security.action", "access.action", "audit.action"); action != "" {
		eventID = eventID + ":" + action
	}

	pairs := make([]string, 0, len(ev.Attributes)+10)
	add := func(k, v string) {
		if k == "" || v == "" {
			return
		}
		pairs = append(pairs, k+"="+escapeLEEFValue(v))
	}

	add("devTime", ts.UTC().Format(time.RFC3339))
	add("dataset", ev.Dataset)
	add("zone", ev.Zone)
	add("cfRayId", ev.RayID)
	add("src", attrString(ev.Attributes, "client.ip"))
	add("dst", attrString(ev.Attributes, "http.host"))
	add("url", attrString(ev.Attributes, "http.path"))
	add("action", attrString(ev.Attributes, "security.action", "access.action", "audit.action"))
	add("usrName", attrString(ev.Attributes, "user.email", "actor.email"))
	add("sev", strconv.Itoa(mapCEFSeverity(ev.Severity)))
	add("msg", ev.Message)

	// Append remaining attributes deterministically.
	if len(ev.Attributes) > 0 {
		keys := make([]string, 0, len(ev.Attributes))
		for k := range ev.Attributes {
			switch k {
			case "client.ip", "http.host", "http.path", "security.action", "access.action", "audit.action", "user.email", "actor.email":
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v := anyToString(ev.Attributes[k]); v != "" {
				add(k, v)
			}
		}
	}

	header := fmt.Sprintf("LEEF:2.0|OdysseyLab|cloudflare-telemetry|%s|%s|\t", escapeLEEFHeader(version), escapeLEEFHeader(eventID))
	return header + strings.Join(pairs, "\t")
}

// formatCEF encodes an ArcSight/Wazuh/Graylog CEF:0 payload.
func formatCEF(ev model.LogEvent, ts time.Time, version string) string {
	dataset := ev.Dataset
	if dataset == "" {
		dataset = "cloudflare"
	}
	name := ev.Message
	if name == "" {
		name = "Cloudflare " + dataset + " event"
	}
	sev := mapCEFSeverity(ev.Severity)

	exts := make([]string, 0, len(ev.Attributes)+8)
	add := func(k, v string) {
		if k == "" || v == "" {
			return
		}
		exts = append(exts, k+"="+escapeCEFExtValue(v))
	}

	add("rt", strconv.FormatInt(ts.UTC().UnixMilli(), 10))
	add("src", attrString(ev.Attributes, "client.ip"))
	add("dhost", attrString(ev.Attributes, "http.host"))
	add("request", attrString(ev.Attributes, "http.path"))
	add("requestMethod", attrString(ev.Attributes, "http.method"))
	add("act", attrString(ev.Attributes, "security.action", "access.action", "audit.action"))
	add("suser", attrString(ev.Attributes, "user.email", "actor.email"))
	add("cs1Label", "cfRayId")
	add("cs1", ev.RayID)
	add("cs2Label", "zone")
	add("cs2", ev.Zone)
	add("msg", ev.Message)

	header := fmt.Sprintf("CEF:0|OdysseyLab|cloudflare-telemetry|%s|%s|%s|%d|",
		escapeCEFHeader(version),
		escapeCEFHeader(dataset),
		escapeCEFHeader(name),
		sev,
	)
	return header + strings.Join(exts, " ")
}

func attrString(attrs map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := attrs[k]; ok {
			if s := anyToString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func anyToString(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprint(t)
	}
}

func stripControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if r == 0 || (r < 0x20 && r != '\t' && r != '\r' && r != '\n') || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func escapeLEEFHeader(s string) string {
	s = stripControlChars(s)
	s = strings.ReplaceAll(s, "|", "_")
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func escapeLEEFValue(s string) string {
	s = stripControlChars(s)
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func escapeCEFHeader(s string) string {
	s = stripControlChars(s)
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func escapeCEFExtValue(s string) string {
	s = stripControlChars(s)
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "=", `\=`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}
