package cmd

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/hysteria/extras/v2/pppbridge"
	"go.uber.org/zap"
)

const (
	defaultAsymmetryGrace       = 15 * time.Second
	defaultAsymmetryInterval    = 3 * time.Second
	defaultAsymmetryStreak      = 4
	defaultAsymmetryMinSibPkts  = 50.0
	defaultAsymmetryMinSibBytes = 65536.0
	defaultAsymmetryMinShare    = 0.08
)

type siblingByteReading struct {
	pid    int
	rx     uint64
	rxPkts uint64
	at     time.Time
}

// pppBundleWatchdog monitors this member link's inbound packet rate against
// live sibling links of the same OpenWrt Multilink PPP interface. When at
// least one sibling is actively receiving healthy download traffic and this
// link receives almost none of the striped fragments across several
// consecutive windows, it aborts this link with ReasonLinkDegraded so the LNS
// stops striping download fragments onto it. It never triggers when no healthy
// active sibling exists.
type pppBundleWatchdog struct {
	selfBytesPath string
	counters      *pppbridge.Counters
	cancel        context.CancelFunc

	grace       time.Duration
	interval    time.Duration
	needStreak  int
	minSibPkts  float64
	minSibBytes float64
	minShare    float64
	aliveFn     func(pid int) bool

	started  atomic.Bool
	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}

	mu  sync.Mutex
	err error
}

func newPPPBundleWatchdog(counters *pppbridge.Counters, cancel context.CancelFunc) *pppBundleWatchdog {
	return &pppBundleWatchdog{
		selfBytesPath: os.Getenv(pppBytesEnv),
		counters:      counters,
		cancel:        cancel,
		grace:         defaultAsymmetryGrace,
		interval:      defaultAsymmetryInterval,
		needStreak:    defaultAsymmetryStreak,
		minSibPkts:    defaultAsymmetryMinSibPkts,
		minSibBytes:   defaultAsymmetryMinSibBytes,
		minShare:      defaultAsymmetryMinShare,
		aliveFn:       processAlive,
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}
}

func parseBundleBytesGlob(selfPath string) (dir, glob string, ok bool) {
	if selfPath == "" {
		return "", "", false
	}
	dir = filepath.Dir(selfPath)
	base := filepath.Base(selfPath)
	if !strings.HasPrefix(base, "hysteria-") || !strings.HasSuffix(base, ".bytes") {
		return "", "", false
	}
	stem := strings.TrimSuffix(base, ".bytes")
	dash := strings.LastIndexByte(stem, '-')
	if dash <= len("hysteria-") {
		return "", "", false
	}
	slot := stem[dash+1:]
	if _, err := strconv.Atoi(slot); err != nil {
		return "", "", false
	}
	prefix := stem[:dash+1]
	return dir, filepath.Join(dir, prefix+"*.bytes"), true
}

func (w *pppBundleWatchdog) start() {
	if w == nil || w.counters == nil || w.cancel == nil {
		return
	}
	dir, glob, ok := parseBundleBytesGlob(w.selfBytesPath)
	if !ok {
		return
	}
	if !w.started.CompareAndSwap(false, true) {
		return
	}
	go w.loop(dir, glob)
}

func (w *pppBundleWatchdog) stop() {
	if w == nil || !w.started.Load() {
		return
	}
	w.stopOnce.Do(func() { close(w.stopCh) })
	<-w.doneCh
}

func (w *pppBundleWatchdog) Err() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func (w *pppBundleWatchdog) loop(dir, glob string) {
	defer close(w.doneCh)
	_ = dir

	graceTimer := time.NewTimer(w.grace)
	select {
	case <-graceTimer.C:
	case <-w.stopCh:
		graceTimer.Stop()
		return
	}

	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	prevSelf := w.counters.Read()
	prevAt := time.Now()
	prevSibs := w.readSiblings(glob, prevAt)
	streak := 0

	for {
		select {
		case <-w.stopCh:
			return
		case now := <-ticker.C:
			dt := now.Sub(prevAt).Seconds()
			if dt <= 0 {
				continue
			}
			curSelf := w.counters.Read()
			selfPktRate := float64(curSelf.RxFrames-prevSelf.RxFrames) / dt
			prevSelf = curSelf
			prevAt = now

			curSibs := w.readSiblings(glob, now)
			maxSibPktRate := 0.0
			healthySiblings := 0
			for path, cur := range curSibs {
				prev, ok := prevSibs[path]
				if !ok || prev.pid != cur.pid || cur.rxPkts < prev.rxPkts || cur.rx < prev.rx {
					continue
				}
				sibDt := cur.at.Sub(prev.at).Seconds()
				if sibDt <= 0 {
					continue
				}
				pktRate := float64(cur.rxPkts-prev.rxPkts) / sibDt
				byteRate := float64(cur.rx-prev.rx) / sibDt
				if pktRate >= w.minSibPkts && byteRate >= w.minSibBytes {
					healthySiblings++
					if pktRate > maxSibPktRate {
						maxSibPktRate = pktRate
					}
				}
			}
			prevSibs = curSibs

			if healthySiblings == 0 {
				streak = 0
				continue
			}
			if selfPktRate < maxSibPktRate*w.minShare {
				streak++
				if streak >= w.needStreak {
					if logger != nil {
						logger.Warn("evicting asymmetric member link from bundle",
							zap.Float64("selfRxPktsPerSec", selfPktRate),
							zap.Float64("maxSiblingRxPktsPerSec", maxSibPktRate),
							zap.Int("healthySiblings", healthySiblings))
					}
					w.mu.Lock()
					w.err = &pppbridge.LinkDownError{
						Reason: pppbridge.SessionReason{
							Code:    pppbridge.ReasonLinkDegraded,
							Message: "download throughput collapsed relative to bundle",
						},
					}
					w.mu.Unlock()
					w.cancel()
					return
				}
			} else {
				streak = 0
			}
		}
	}
}

func (w *pppBundleWatchdog) readSiblings(glob string, now time.Time) map[string]siblingByteReading {
	matches, err := filepath.Glob(glob)
	if err != nil {
		return nil
	}
	out := make(map[string]siblingByteReading, len(matches))
	for _, path := range matches {
		if filepath.Clean(path) == filepath.Clean(w.selfBytesPath) {
			continue
		}
		stem := strings.TrimSuffix(path, ".bytes")
		if !siblingLinkIsUp(stem) {
			continue
		}
		r, ok := readSiblingBytesFile(path, now)
		if !ok {
			continue
		}
		if w.aliveFn != nil && !w.aliveFn(r.pid) {
			continue
		}
		out[path] = r
	}
	return out
}

func siblingLinkIsUp(stem string) bool {
	if clientUp, clientDown := readClientUpDown(stem + ".client"); clientDown {
		return false
	} else if clientUp {
		return true
	}
	return siblingStateIsUp(stem + ".state")
}

func readClientUpDown(path string) (up, down bool) {
	f, err := os.Open(path)
	if err != nil {
		return false, false
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		switch s.Text() {
		case "state=up":
			return true, false
		case "state=down":
			return false, true
		}
	}
	return false, false
}

func siblingStateIsUp(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		switch s.Text() {
		case "state=up", "joined=1":
			return true
		}
	}
	return false
}

func readSiblingBytesFile(path string, now time.Time) (siblingByteReading, bool) {
	f, err := os.Open(path)
	if err != nil {
		return siblingByteReading{}, false
	}
	defer f.Close()

	var r siblingByteReading
	r.at = now
	var hasPID, hasRx, hasRxPkts bool
	s := bufio.NewScanner(f)
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "pid":
			if pid, err := strconv.Atoi(v); err == nil && pid > 0 {
				r.pid = pid
				hasPID = true
			}
		case "rx":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				r.rx = n
				hasRx = true
			}
		case "rxpkts":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				r.rxPkts = n
				hasRxPkts = true
			}
		}
	}
	if s.Err() != nil || !hasPID || !hasRx || !hasRxPkts {
		return siblingByteReading{}, false
	}
	return r, true
}
