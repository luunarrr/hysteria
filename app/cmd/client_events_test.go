package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/extras/v2/pppbridge"
)

func TestPPPStructuredErrorClassification(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantLayer string
		wantCode  string
		wantPerm  bool
		wantDet   string
	}{
		{
			name:      "auth error",
			err:       coreErrs.AuthError{StatusCode: 401},
			wantLayer: "hy_auth",
			wantCode:  "AUTH_FAILED",
			wantPerm:  true,
		},
		{
			name: "no route permanent",
			err: &pppbridge.LinkDownError{
				Reason: pppbridge.SessionReason{
					Code:    pppbridge.ReasonNoRoute,
					Message: "realm missing",
				},
			},
			wantLayer: "hy_auth",
			wantCode:  "NO_ROUTE",
			wantPerm:  true,
			wantDet:   "realm missing",
		},
		{
			name: "lns unreachable",
			err: &pppbridge.LinkDownError{
				Reason: pppbridge.SessionReason{
					Code:    pppbridge.ReasonLNSUnreachable,
					Message: "connect refused",
				},
			},
			wantLayer: "l2tp",
			wantCode:  "LNS_UNREACHABLE",
			wantPerm:  false,
			wantDet:   "connect refused",
		},
		{
			name: "link degraded",
			err: &pppbridge.LinkDownError{
				Reason: pppbridge.SessionReason{
					Code:    pppbridge.ReasonLinkDegraded,
					Message: "down=4/24",
				},
			},
			wantLayer: "quality",
			wantCode:  "LINK_DEGRADED",
			wantPerm:  false,
			wantDet:   "down=4/24",
		},
		{
			name:      "timeout",
			err:       context.DeadlineExceeded,
			wantLayer: "transport",
			wantCode:  "DIAL_TIMEOUT",
			wantPerm:  false,
		},
		{
			name:      "generic transport error",
			err:       errors.New("connection reset"),
			wantLayer: "transport",
			wantCode:  "LINK_DOWN",
			wantPerm:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := pppStructuredError(tt.err)
			if got == nil {
				t.Fatalf("expected non-nil error")
			}
			if got.Layer != tt.wantLayer || got.Code != tt.wantCode || got.Permanent != tt.wantPerm || got.Detail != tt.wantDet {
				t.Fatalf("got %+v, want layer=%q code=%q perm=%v detail=%q",
					got, tt.wantLayer, tt.wantCode, tt.wantPerm, tt.wantDet)
			}
		})
	}
}

func TestPPPEventJSONLRoundTrip(t *testing.T) {
	dir := t.TempDir()
	evPath := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(evPath, nil, 0o600); err != nil {
		t.Fatalf("create events file: %v", err)
	}

	t.Setenv(pppEventsEnv, evPath)
	t.Setenv(pppIfaceEnv, "vpn")
	t.Setenv(pppSlotKeyEnv, "udp:198.51.100.1:443")
	t.Setenv(pppAttemptEnv, "7")
	defer func() {
		pppEvents.mu.Lock()
		pppEvents.resetLocked()
		pppEvents.mu.Unlock()
	}()

	emitPPPDialing()
	if pppEvents.lastErr != nil {
		t.Fatalf("emitPPPDialing error: %v", pppEvents.lastErr)
	}
	emitPPPRoutePin("198.51.100.1/32", "192.0.2.1", "eth0")
	emitPPPSessionUp(1390, 1340)
	emitPPPStats(pppbridge.Snapshot{RxBytes: 1200, TxBytes: 3400, RxFrames: 10, TxFrames: 20},
		[]pppSample{{rx: 100, tx: 200}}, 15*time.Second, 1000)
	emitPPPSessionDown(context.DeadlineExceeded)
	emitPPPSignalled()

	f, err := os.Open(evPath)
	if err != nil {
		t.Fatalf("open events file: %v", err)
	}
	defer f.Close()

	var events []pppEvent
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev pppEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		events = append(events, ev)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(events) != 6 {
		t.Fatalf("got %d events, want 6", len(events))
	}

	if events[0].Type != "dialing" || events[0].Interface != "vpn" || events[0].SlotKey != "udp:198.51.100.1:443" || events[0].AttemptID != 7 || events[0].PID <= 0 {
		t.Fatalf("unexpected dialing event: %+v", events[0])
	}
	if events[1].Type != "route_pin" || events[1].Pin == nil || events[1].Pin.Dst != "198.51.100.1/32" || events[1].Pin.Via != "192.0.2.1" || events[1].Pin.Dev != "eth0" {
		t.Fatalf("unexpected route_pin event: %+v", events[1])
	}
	if events[2].Type != "session_up" || events[2].LinkMRU != 1390 || events[2].PathMRU != 1340 {
		t.Fatalf("unexpected session_up event: %+v", events[2])
	}
	if events[3].Type != "stats" || events[3].RxBytes != 1200 || events[3].TxBytes != 3400 || events[3].ForSec != 15 || events[3].Hist != "100:200" {
		t.Fatalf("unexpected stats event: %+v", events[3])
	}
	if events[4].Type != "session_down" || events[4].Error == nil || events[4].Error.Code != "DIAL_TIMEOUT" || events[4].Error.Layer != "transport" {
		t.Fatalf("unexpected session_down event: %+v", events[4])
	}
	if events[5].Type != "signalled" {
		t.Fatalf("unexpected signalled event: %+v", events[5])
	}
}

func TestPPPEventUnixgramRoundTrip(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "hye-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(dir)
	sockPath := filepath.Join(dir, "mgr.sock")

	srv, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sockPath, Net: "unixgram"})
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("unixgram blocked by sandbox: %v", err)
		}
		t.Fatalf("listen unixgram: %v", err)
	}
	defer srv.Close()

	t.Setenv(pppEventsEnv, sockPath)
	t.Setenv(pppIfaceEnv, "vpn")
	t.Setenv(pppSlotKeyEnv, "udp:198.51.100.1:443")
	t.Setenv(pppAttemptEnv, "9")
	defer func() {
		pppEvents.mu.Lock()
		pppEvents.resetLocked()
		pppEvents.mu.Unlock()
	}()

	emitPPPDialing()
	if errors.Is(pppEvents.lastErr, syscall.EPERM) {
		t.Skipf("unixgram connect blocked by sandbox: %v", pppEvents.lastErr)
	}
	if pppEvents.lastErr != nil {
		t.Fatalf("emitPPPDialing error: %v", pppEvents.lastErr)
	}

	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4096)
	n, err := srv.Read(buf)
	if err != nil {
		t.Fatalf("read datagram: %v", err)
	}
	var ev pppEvent
	if err := json.Unmarshal(buf[:n], &ev); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if ev.Type != "dialing" || ev.AttemptID != 9 {
		t.Fatalf("unexpected unixgram event: %+v", ev)
	}
}
