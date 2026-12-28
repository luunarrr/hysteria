package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/extras/v2/pppbridge"
)

// Structured event IPC from the Hysteria client to hysteria-mgr.
//
// When HYSTERIA_PPP_EVENTS names a Unix datagram socket (e.g.
// /var/run/hysteria-mgr.sock), the client publishes compact JSON datagrams
// tagged with (interface, slot_key, attempt_id, pid). Every write is
// non-blocking and best-effort so a stopped or restarting manager can never
// stall or fail a running tunnel; the next datagram reconnects automatically.
const (
	pppEventsEnv  = "HYSTERIA_PPP_EVENTS"
	pppIfaceEnv   = "HYSTERIA_PPP_IFACE"
	pppSlotKeyEnv = "HYSTERIA_PPP_SLOT_KEY"
	pppAttemptEnv = "HYSTERIA_PPP_ATTEMPT"
)

type pppEventError struct {
	Layer     string `json:"layer"`
	Code      string `json:"code"`
	Permanent bool   `json:"permanent"`
	Detail    string `json:"detail,omitempty"`
}

type pppEventPin struct {
	Dst string `json:"dst"`
	Via string `json:"via,omitempty"`
	Dev string `json:"dev"`
}

type pppEvent struct {
	Type       string         `json:"type"`
	Interface  string         `json:"interface,omitempty"`
	SlotKey    string         `json:"slot_key,omitempty"`
	AttemptID  int64          `json:"attempt_id,omitempty"`
	PID        int            `json:"pid"`
	LinkMRU    int            `json:"link_mru,omitempty"`
	PathMRU    int            `json:"path_mru,omitempty"`
	RxBytes    uint64         `json:"rx_bytes,omitempty"`
	TxBytes    uint64         `json:"tx_bytes,omitempty"`
	RxPackets  uint64         `json:"rx_packets,omitempty"`
	TxPackets  uint64         `json:"tx_packets,omitempty"`
	ForSec     int            `json:"for,omitempty"`
	HistStepMs int64          `json:"hist_step_ms,omitempty"`
	Hist       string         `json:"hist,omitempty"`
	Pin        *pppEventPin   `json:"pin,omitempty"`
	Error      *pppEventError `json:"error,omitempty"`
}

type pppEventSender struct {
	mu      sync.Mutex
	path    string
	conn    *net.UnixConn
	lastErr error
}

var pppEvents pppEventSender

func (s *pppEventSender) resetLocked() {
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
	s.path = ""
}

func (s *pppEventSender) send(ev pppEvent) {
	path := os.Getenv(pppEventsEnv)
	if path == "" {
		return
	}

	ev.Interface = os.Getenv(pppIfaceEnv)
	ev.SlotKey = os.Getenv(pppSlotKeyEnv)
	if raw := os.Getenv(pppAttemptEnv); raw != "" {
		if id, err := strconv.ParseInt(raw, 10, 64); err == nil && id > 0 {
			ev.AttemptID = id
		}
	}
	ev.PID = os.Getpid()

	payload, err := json.Marshal(ev)
	if err != nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.path != path {
		s.resetLocked()
	}

	fi, statErr := os.Stat(path)
	if statErr == nil && fi.Mode()&os.ModeSocket == 0 {
		// Regular file / pipe sink (useful for offline tests and trace capture).
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			s.lastErr = err
			return
		}
		_, err = f.Write(append(payload, '\n'))
		_ = f.Close()
		s.lastErr = err
		return
	}

	for attempt := 0; attempt < 2; attempt++ {
		if s.conn == nil {
			conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
			if err != nil {
				s.lastErr = err
				return
			}
			s.conn = conn
			s.path = path
		}
		_ = s.conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
		_, err := s.conn.Write(payload)
		if err == nil {
			s.lastErr = nil
			return
		}
		s.lastErr = err
		// Socket may have been recreated after a manager restart; reconnect once.
		s.resetLocked()
	}
}

func emitPPPDialing() {
	pppEvents.send(pppEvent{Type: "dialing"})
}

func emitPPPSessionUp(linkMRU, pathMRU int) {
	pppEvents.send(pppEvent{
		Type:    "session_up",
		LinkMRU: linkMRU,
		PathMRU: pathMRU,
	})
}

func emitPPPStats(s pppbridge.Snapshot, hist []pppSample, uptime time.Duration, stepMs int64) {
	forSec := int(uptime / time.Second)
	if forSec < 0 {
		forSec = 0
	}
	pppEvents.send(pppEvent{
		Type:       "stats",
		RxBytes:    s.RxBytes,
		TxBytes:    s.TxBytes,
		RxPackets:  s.RxFrames,
		TxPackets:  s.TxFrames,
		ForSec:     forSec,
		HistStepMs: stepMs,
		Hist:       encodePPPHistory(hist),
	})
}

func emitPPPRoutePin(dst, via, dev string) {
	if dst == "" || dev == "" {
		return
	}
	pppEvents.send(pppEvent{
		Type: "route_pin",
		Pin:  &pppEventPin{Dst: dst, Via: via, Dev: dev},
	})
}

func emitPPPRouteUnpin() {
	pppEvents.send(pppEvent{Type: "route_unpin"})
}

func emitPPPSignalled() {
	pppEvents.send(pppEvent{Type: "signalled"})
}

func emitPPPSessionDown(err error) {
	pppEvents.send(pppEvent{
		Type:  "session_down",
		Error: pppStructuredError(err),
	})
}

// pppStructuredError classifies a client-side failure into a typed layer,
// contract reason code, permanence flag, and sanitized detail string.
func pppStructuredError(err error) *pppEventError {
	if err == nil {
		return nil
	}

	var authErr coreErrs.AuthError
	if errors.As(err, &authErr) {
		return &pppEventError{
			Layer:     "hy_auth",
			Code:      pppStatusAuthFailed,
			Permanent: true,
		}
	}

	var linkDown *pppbridge.LinkDownError
	if errors.As(err, &linkDown) {
		code := linkDown.Reason.Code.String()
		layer := "transport"
		switch code {
		case "NO_ROUTE", "AUTH_FAILED":
			layer = "hy_auth"
		case "LNS_UNREACHABLE", "LNS_DISCONNECTED", "NO_LNS":
			layer = "l2tp"
		case "LINK_DEGRADED", "PATH_NARROWED":
			layer = "quality"
		}
		return &pppEventError{
			Layer:     layer,
			Code:      code,
			Permanent: linkDown.Reason.Code.Permanent(),
			Detail:    sanitizePPPDetail(linkDown.Reason.Message),
		}
	}

	var netErr net.Error
	msg := err.Error()
	lower := strings.ToLower(msg)
	if errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &netErr) && netErr.Timeout()) ||
		strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "timed out") {
		return &pppEventError{
			Layer:     "transport",
			Code:      "DIAL_TIMEOUT",
			Permanent: false,
		}
	}

	return &pppEventError{
		Layer:     "transport",
		Code:      "LINK_DOWN",
		Permanent: false,
	}
}
