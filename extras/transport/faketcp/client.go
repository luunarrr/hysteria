package faketcp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

const (
	clientPendingQueueCap = 16
	clientRecvQueueCap    = 256
	handshakeRetryPeriod  = 300 * time.Millisecond
	maxHandshakeRetries   = 5
)

type clientState uint8

const (
	clientStateIdle clientState = iota
	clientStateSynSent
	clientStateTLSHelloSent
	clientStateEstablished
)

type clientRxItem struct {
	pkt  []byte
	addr *net.UDPAddr
	err  error
}

var _ net.PacketConn = (*ClientPacketConn)(nil)

// ClientPacketConn implements net.PacketConn over a single Fake-TCP flow.
// A background receive loop processes control segments (SYN|ACK, Fake-TLS ServerHello,
// and in-window RSTs) immediately upon arrival regardless of when callers invoke ReadFrom.
type ClientPacketConn struct {
	raw rawTCPConn
	cfg ClientConfig
	now func() time.Time

	mu          sync.Mutex
	state       clientState
	peer        netip.AddrPort
	iss         uint32
	sndNxt      uint32
	rcvNxt      uint32
	clientHello []byte
	pendingTx   [][]byte
	retryActive bool
	closed      bool

	rxCh    chan clientRxItem
	closeCh chan struct{}

	dlMu         sync.Mutex
	readDeadline time.Time
	dlWake       chan struct{}
}

// DialClient opens a Fake-TCP ClientPacketConn routed towards serverHint.
func DialClient(serverHint net.Addr, cfg ClientConfig) (*ClientPacketConn, error) {
	raw, err := openClientRawConn(serverHint, cfg.Control)
	if err != nil {
		return nil, err
	}
	return newClientWithRaw(raw, cfg), nil
}

func newClientWithRaw(raw rawTCPConn, cfg ClientConfig) *ClientPacketConn {
	c := &ClientPacketConn{
		raw:     raw,
		cfg:     cfg,
		now:     time.Now,
		rxCh:    make(chan clientRxItem, clientRecvQueueCap),
		closeCh: make(chan struct{}),
		dlWake:  make(chan struct{}),
	}
	go c.recvLoop()
	return c
}

func (c *ClientPacketConn) recvLoop() {
	buf := make([]byte, rawReadBufSize)
	for {
		seg, srcIP, dstIP, _, err := c.raw.ReadSegment(buf)
		if err != nil {
			select {
			case <-c.closeCh:
				return
			default:
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			select {
			case c.rxCh <- clientRxItem{err: err}:
			case <-c.closeCh:
			}
			return
		}
		srcIP = srcIP.Unmap()
		localIP := c.raw.LocalIP().Unmap()
		if !dstIP.IsValid() {
			dstIP = localIP
		} else {
			dstIP = dstIP.Unmap()
		}
		if !verifyTCPChecksum(srcIP, dstIP, seg) {
			continue
		}
		th, payload, ok := parseTCP(seg)
		if !ok || th.DstPort != c.raw.LocalPort() {
			continue
		}
		frames, peerAddr := c.handleIncoming(srcIP, th, payload)
		for _, pkt := range frames {
			select {
			case c.rxCh <- clientRxItem{pkt: pkt, addr: peerAddr}:
			case <-c.closeCh:
				return
			default:
				// Drop oldest or excess if consumer falls behind, just like a kernel UDP socket queue.
			}
		}
	}
}

func (c *ClientPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.dlMu.Lock()
		dl := c.readDeadline
		wake := c.dlWake
		c.dlMu.Unlock()

		var timerC <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, nil, syscallErrTimeout{}
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}

		select {
		case item := <-c.rxCh:
			if timer != nil {
				timer.Stop()
			}
			if item.err != nil {
				return 0, nil, item.err
			}
			return copy(p, item.pkt), item.addr, nil
		case <-timerC:
			return 0, nil, syscallErrTimeout{}
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		case <-c.closeCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		}
	}
}

func (c *ClientPacketConn) handleIncoming(srcIP netip.Addr, th tcpHeader, payload []byte) ([][]byte, *net.UDPAddr) {
	c.mu.Lock()
	if c.closed || c.state == clientStateIdle {
		c.mu.Unlock()
		return nil, nil
	}
	if srcIP != c.peer.Addr() || th.SrcPort != c.peer.Port() {
		c.mu.Unlock()
		return nil, nil
	}

	// RFC 793 / RFC 5961 RST validation:
	// - In SYN_SENT (rcvNxt not yet known): accept RST|ACK acknowledging iss+1.
	// - Once SYN|ACK has set rcvNxt: accept RST whose th.Seq lies in our receive window
	//   around rcvNxt (which equals the peer's outgoing sequence / our last sent th.Ack),
	//   rejecting blind off-path RST guesses while recovering instantly after server restarts.
	if th.Flags&FlagRST != 0 {
		validRST := false
		if c.state == clientStateSynSent {
			validRST = th.Flags&FlagACK != 0 && th.Ack == c.iss+1
		} else {
			validRST = seqInSendWindow(th.Seq, c.rcvNxt)
		}
		if validRST {
			c.state = clientStateIdle
			c.clientHello = nil
		}
		c.mu.Unlock()
		return nil, nil
	}

	switch c.state {
	case clientStateSynSent:
		if th.Flags&(FlagSYN|FlagACK) != (FlagSYN|FlagACK) || th.Ack != c.iss+1 {
			c.mu.Unlock()
			return nil, nil
		}
		c.sndNxt = c.iss + 1
		c.rcvNxt = th.Seq + 1
		peer := c.peer

		if c.cfg.FakeSNI != "" {
			ch, err := buildClientHello(c.cfg.FakeSNI, c.cfg.PSK, c.now())
			if err != nil {
				c.mu.Unlock()
				return nil, nil
			}
			c.clientHello = ch
			c.state = clientStateTLSHelloSent
			ackSeq := c.sndNxt
			ackNum := c.rcvNxt
			c.sndNxt += uint32(len(ch))
			c.mu.Unlock()

			_ = c.sendRawSegment(peer, ackSeq, ackNum, FlagACK, 0, nil)
			_ = c.sendRawSegment(peer, ackSeq, ackNum, FlagPSH|FlagACK, 0, ch)
			return nil, nil
		}

		c.state = clientStateEstablished
		queued := c.drainPendingLocked()
		ackSeq := c.sndNxt
		ackNum := c.rcvNxt
		c.mu.Unlock()

		_ = c.sendRawSegment(peer, ackSeq, ackNum, FlagACK, 0, nil)
		c.flushQueuedDatagrams(peer, queued, false)
		return nil, nil

	case clientStateTLSHelloSent:
		if th.Flags&FlagACK == 0 || len(payload) == 0 || !isServerHelloFlight(payload) {
			c.mu.Unlock()
			return nil, nil
		}
		segEnd := th.Seq + uint32(len(payload))
		if seqAfter(segEnd, c.rcvNxt) {
			c.rcvNxt = segEnd
		}
		c.state = clientStateEstablished
		c.clientHello = nil
		queued := c.drainPendingLocked()
		peer := c.peer

		finFlight, err := buildClientFinishedFlight()
		var finSeq, finAck uint32
		if err == nil {
			finSeq = c.sndNxt
			finAck = c.rcvNxt
			c.sndNxt += uint32(len(finFlight))
		}
		c.mu.Unlock()

		if len(finFlight) > 0 {
			_ = c.sendRawSegment(peer, finSeq, finAck, FlagPSH|FlagACK, 0, finFlight)
		}
		c.flushQueuedDatagrams(peer, queued, true)
		return nil, nil

	case clientStateEstablished:
		if th.Flags&(FlagSYN|FlagACK) == (FlagSYN|FlagACK) && len(payload) == 0 {
			peer := c.peer
			seq := c.sndNxt
			ack := c.rcvNxt
			c.mu.Unlock()
			_ = c.sendRawSegment(peer, seq, ack, FlagACK, 0, nil)
			return nil, nil
		}
		if len(payload) == 0 {
			c.mu.Unlock()
			return nil, nil
		}
		if c.cfg.FakeSNI != "" && isServerHelloFlight(payload) {
			segEnd := th.Seq + uint32(len(payload))
			if seqAfter(segEnd, c.rcvNxt) {
				c.rcvNxt = segEnd
			}
			peer := c.peer
			seq := c.sndNxt
			ack := c.rcvNxt
			c.mu.Unlock()
			_ = c.sendRawSegment(peer, seq, ack, FlagACK, 0, nil)
			return nil, nil
		}

		segEnd := th.Seq + uint32(len(payload))
		if seqAfter(segEnd, c.rcvNxt) {
			c.rcvNxt = segEnd
		}
		peerAddr := udpAddrFromAddrPort(c.peer)
		useTLS := c.cfg.FakeSNI != ""
		c.mu.Unlock()

		var frames [][]byte
		emit := func(pkt []byte) {
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			frames = append(frames, cp)
		}
		var ok bool
		if useTLS {
			ok = unframeTLSRecords(payload, nil, emit)
		} else {
			ok = unframePlain(payload, emit)
		}
		if !ok || len(frames) == 0 {
			return nil, nil
		}
		return frames, peerAddr
	}

	c.mu.Unlock()
	return nil, nil
}

func (c *ClientPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) < MinPayloadSize {
		return 0, ErrPayloadTooSmall
	}
	if len(p) > MaxPayloadSize {
		return 0, ErrPayloadTooLarge
	}
	dst, ok := addrPortFromNetAddr(addr)
	if !ok {
		return 0, errors.New("faketcp: invalid destination address")
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}

	if c.state == clientStateIdle || c.peer != dst {
		c.peer = dst
		c.iss = randomUint32()
		c.sndNxt = c.iss + 1
		c.rcvNxt = 0
		c.clientHello = nil
		c.state = clientStateSynSent
		c.enqueuePendingLocked(p)
		iss := c.iss
		startRetry := !c.retryActive
		if startRetry {
			c.retryActive = true
		}
		c.mu.Unlock()

		if startRetry {
			go c.handshakeRetryLoop()
		}
		mss := DefaultMSSv4
		if dst.Addr().Is6() {
			mss = DefaultMSSv6
		}
		if err := c.sendRawSegment(dst, iss, 0, FlagSYN, mss, nil); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	if c.state != clientStateEstablished {
		c.enqueuePendingLocked(p)
		c.mu.Unlock()
		return len(p), nil
	}

	useTLS := c.cfg.FakeSNI != ""
	frameLen := PlainFrameHeaderLen + len(p)
	if useTLS {
		frameLen = TLSRecordHeaderLen + len(p)
	}
	seq := c.sndNxt
	ack := c.rcvNxt
	peer := c.peer
	c.sndNxt += uint32(frameLen)
	c.mu.Unlock()

	if err := c.sendFramedDatagram(peer, seq, ack, p, useTLS); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *ClientPacketConn) handshakeRetryLoop() {
	ticker := time.NewTicker(handshakeRetryPeriod)
	defer ticker.Stop()

	retries := 0
	for {
		select {
		case <-c.closeCh:
			return
		case <-ticker.C:
			c.mu.Lock()
			if c.closed || c.state == clientStateEstablished || c.state == clientStateIdle {
				c.retryActive = false
				c.mu.Unlock()
				return
			}
			retries++
			if retries > maxHandshakeRetries {
				c.state = clientStateIdle
				c.clientHello = nil
				c.retryActive = false
				c.mu.Unlock()
				return
			}
			state := c.state
			peer := c.peer
			iss := c.iss
			rcvNxt := c.rcvNxt
			ch := c.clientHello
			c.mu.Unlock()

			switch state {
			case clientStateSynSent:
				mss := DefaultMSSv4
				if peer.Addr().Is6() {
					mss = DefaultMSSv6
				}
				_ = c.sendRawSegment(peer, iss, 0, FlagSYN, mss, nil)
			case clientStateTLSHelloSent:
				if len(ch) > 0 {
					_ = c.sendRawSegment(peer, iss+1, rcvNxt, FlagPSH|FlagACK, 0, ch)
				}
			}
		}
	}
}

func (c *ClientPacketConn) enqueuePendingLocked(p []byte) {
	cp := make([]byte, len(p))
	copy(cp, p)
	if len(c.pendingTx) >= clientPendingQueueCap {
		c.pendingTx[0] = nil
		c.pendingTx = c.pendingTx[1:]
	}
	c.pendingTx = append(c.pendingTx, cp)
}

func (c *ClientPacketConn) drainPendingLocked() [][]byte {
	if len(c.pendingTx) == 0 {
		return nil
	}
	out := c.pendingTx
	c.pendingTx = nil
	return out
}

func (c *ClientPacketConn) flushQueuedDatagrams(peer netip.AddrPort, pkts [][]byte, useTLS bool) {
	for _, pkt := range pkts {
		frameLen := PlainFrameHeaderLen + len(pkt)
		if useTLS {
			frameLen = TLSRecordHeaderLen + len(pkt)
		}
		c.mu.Lock()
		if c.closed || c.state != clientStateEstablished || c.peer != peer {
			c.mu.Unlock()
			return
		}
		seq := c.sndNxt
		ack := c.rcvNxt
		c.sndNxt += uint32(frameLen)
		c.mu.Unlock()

		_ = c.sendFramedDatagram(peer, seq, ack, pkt, useTLS)
	}
}

func (c *ClientPacketConn) sendFramedDatagram(peer netip.AddrPort, seq, ack uint32, payload []byte, useTLS bool) error {
	hdrOverhead := PlainFrameHeaderLen
	if useTLS {
		hdrOverhead = TLSRecordHeaderLen
	}
	buf := make([]byte, TCPHeaderMinLen+hdrOverhead+len(payload))
	var (
		n   int
		err error
	)
	if useTLS {
		n, err = frameTLSRecord(buf[TCPHeaderMinLen:], payload)
	} else {
		n, err = framePlain(buf[TCPHeaderMinLen:], payload)
	}
	if err != nil {
		return err
	}
	th := tcpHeader{
		SrcPort: c.raw.LocalPort(),
		DstPort: peer.Port(),
		Seq:     seq,
		Ack:     ack,
		Flags:   FlagPSH | FlagACK,
		Window:  DefaultWindowSize,
	}
	segLen := marshalTCP(buf, th, 0, buf[TCPHeaderMinLen:TCPHeaderMinLen+n], c.raw.LocalIP(), peer.Addr())
	return c.raw.WriteSegment(buf[:segLen], c.raw.LocalIP(), peer.Addr(), 0)
}

func (c *ClientPacketConn) sendRawSegment(peer netip.AddrPort, seq, ack uint32, flags uint8, synMSS uint16, payload []byte) error {
	hdrLen := TCPHeaderMinLen
	if synMSS > 0 {
		hdrLen = TCPSYNHeaderLen
	}
	buf := make([]byte, hdrLen+len(payload))
	th := tcpHeader{
		SrcPort: c.raw.LocalPort(),
		DstPort: peer.Port(),
		Seq:     seq,
		Ack:     ack,
		Flags:   flags,
		Window:  DefaultWindowSize,
	}
	segLen := marshalTCP(buf, th, synMSS, payload, c.raw.LocalIP(), peer.Addr())
	return c.raw.WriteSegment(buf[:segLen], c.raw.LocalIP(), peer.Addr(), 0)
}

func (c *ClientPacketConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	wasEstab := c.state == clientStateEstablished
	peer := c.peer
	seq := c.sndNxt
	ack := c.rcvNxt
	c.pendingTx = nil
	close(c.closeCh)
	c.mu.Unlock()

	if wasEstab {
		_ = c.sendRawSegment(peer, seq, ack, FlagFIN|FlagACK, 0, nil)
	}
	return c.raw.Close()
}

func (c *ClientPacketConn) LocalAddr() net.Addr { return c.raw.LocalAddr() }

func (c *ClientPacketConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *ClientPacketConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDeadline = t
	old := c.dlWake
	c.dlWake = make(chan struct{})
	close(old)
	c.dlMu.Unlock()
	return nil
}

func (c *ClientPacketConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
func (c *ClientPacketConn) SetReadBuffer(bytes int) error      { return c.raw.SetReadBuffer(bytes) }
func (c *ClientPacketConn) SetWriteBuffer(bytes int) error     { return c.raw.SetWriteBuffer(bytes) }

func (c *ClientPacketConn) SyscallConn() (syscall.RawConn, error) {
	return c.raw.SyscallConn()
}

func randomUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}
