package faketcp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	synCookieBucketSeconds = 30
	serverFlowIdleTimeout  = 2 * time.Minute
	serverFlowSweepPeriod  = 30 * time.Second
	serverMaxFlows         = 16384
)

type serverFlow struct {
	mu                sync.Mutex
	localIP           netip.Addr
	ifIndex           int
	sndNxt            uint32
	rcvNxt            uint32
	tlsMode           bool
	gotClientFinished bool
	helloSeq          uint32
	serverHelloFlight []byte
	lastSeen          int64
}

type queuedIncoming struct {
	pkt     []byte
	src     *net.UDPAddr
	localIP netip.Addr
}

var _ net.PacketConn = (*ServerPacketConn)(nil)

// ServerPacketConn implements a multi-client Fake-TCP net.PacketConn with stateless
// SYN-cookie handshakes and automatic per-flow detection of plain vs Fake-TLS framing.
type ServerPacketConn struct {
	raw        rawTCPConn
	cfg        ServerConfig
	now        func() time.Time
	cookieSeed [32]byte
	replay     helloReplayTracker

	flowsMu sync.RWMutex
	flows   map[netip.AddrPort]*serverFlow

	readMu     sync.Mutex
	readRawBuf []byte
	groQueue   []queuedIncoming

	closeOnce sync.Once
	closeCh   chan struct{}
}

// ListenServer opens a Fake-TCP ServerPacketConn on listenAddr.
func ListenServer(listenAddr *net.UDPAddr, cfg ServerConfig) (*ServerPacketConn, error) {
	raw, err := openServerRawConn(listenAddr)
	if err != nil {
		return nil, err
	}
	return newServerWithRaw(raw, cfg), nil
}

func newServerWithRaw(raw rawTCPConn, cfg ServerConfig) *ServerPacketConn {
	s := &ServerPacketConn{
		raw:        raw,
		cfg:        cfg,
		now:        time.Now,
		flows:      make(map[netip.AddrPort]*serverFlow),
		readRawBuf: make([]byte, rawReadBufSize),
		closeCh:    make(chan struct{}),
	}
	_, _ = rand.Read(s.cookieSeed[:])
	go s.sweepLoop()
	return s
}

func (s *ServerPacketConn) sweepLoop() {
	ticker := time.NewTicker(serverFlowSweepPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-s.closeCh:
			return
		case <-ticker.C:
			cutoff := s.now().Add(-serverFlowIdleTimeout).UnixNano()
			s.flowsMu.Lock()
			for k, f := range s.flows {
				f.mu.Lock()
				stale := f.lastSeen < cutoff
				f.mu.Unlock()
				if stale {
					delete(s.flows, k)
				}
			}
			s.flowsMu.Unlock()
		}
	}
}

func (s *ServerPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, _, err := s.readFromInternal(p)
	return n, addr, err
}

func (s *ServerPacketConn) readFromInternal(p []byte) (int, net.Addr, net.IP, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	for {
		if len(s.groQueue) > 0 {
			item := s.groQueue[0]
			s.groQueue[0] = queuedIncoming{}
			s.groQueue = s.groQueue[1:]
			n := copy(p, item.pkt)
			return n, item.src, netIPFromAddr(item.localIP), nil
		}

		seg, srcIP, dstIP, ifIndex, err := s.raw.ReadSegment(s.readRawBuf)
		if err != nil {
			return 0, nil, nil, err
		}
		srcIP = srcIP.Unmap()
		if !dstIP.IsValid() {
			dstIP = s.raw.LocalIP().Unmap()
		} else {
			dstIP = dstIP.Unmap()
		}
		if !verifyTCPChecksum(srcIP, dstIP, seg) {
			continue
		}
		th, payload, ok := parseTCP(seg)
		if !ok || th.DstPort != s.raw.LocalPort() {
			continue
		}

		peer := netip.AddrPortFrom(srcIP, th.SrcPort)
		if item, ready := s.handleSegment(peer, dstIP, ifIndex, th, payload); ready {
			n := copy(p, item.pkt)
			return n, item.src, netIPFromAddr(item.localIP), nil
		}
	}
}

func (s *ServerPacketConn) handleSegment(peer netip.AddrPort, localIP netip.Addr, ifIndex int, th tcpHeader, payload []byte) (queuedIncoming, bool) {
	// 1. Stateless SYN -> SYN|ACK (zero map allocation, SYN-flood immune).
	if th.Flags&(FlagSYN|FlagACK|FlagRST|FlagFIN) == FlagSYN {
		now := s.now()
		isn := s.computeSYNCookie(peer, localIP, now.Unix()/synCookieBucketSeconds)
		mss := DefaultMSSv4
		if peer.Addr().Is6() {
			mss = DefaultMSSv6
		}
		_ = s.sendRawSegment(peer, localIP, ifIndex, isn, th.Seq+1, FlagSYN|FlagACK, mss, nil)
		return queuedIncoming{}, false
	}

	// 2. Teardown flags
	if th.Flags&FlagRST != 0 {
		s.deleteFlow(peer)
		return queuedIncoming{}, false
	}
	if th.Flags&FlagFIN != 0 {
		if f := s.getFlow(peer); f != nil {
			f.mu.Lock()
			seq := f.sndNxt
			ack := th.Seq + 1
			lip := f.localIP
			ifi := f.ifIndex
			f.mu.Unlock()
			s.deleteFlow(peer)
			_ = s.sendRawSegment(peer, lip, ifi, seq, ack, FlagFIN|FlagACK, 0, nil)
		}
		return queuedIncoming{}, false
	}

	if th.Flags&FlagACK == 0 || len(payload) == 0 {
		return queuedIncoming{}, false
	}

	now := s.now()
	f := s.getFlow(peer)

	// 3. First payload packet on a new flow: verify SYN cookie before allocating state.
	if f == nil {
		if !s.verifySYNCookie(peer, localIP, th.Ack-1, now) {
			// Unknown flow with stale/foreign cookie (e.g. server restarted while client
			// kept an old flow): emit RST at th.Ack so the client re-handshakes immediately.
			_ = s.sendRawSegment(peer, localIP, ifIndex, th.Ack, 0, FlagRST, 0, nil)
			return queuedIncoming{}, false
		}

		// Case A: Fake-TLS 1.3 ClientHello
		if ch, isCH := parseClientHello(payload); isCH {
			if !verifyClientHelloAuth(ch, s.cfg.Secrets, now) {
				return queuedIncoming{}, false
			}
			if !s.replay.checkAndRecord(ch.Random, peer.String(), now) {
				return queuedIncoming{}, false
			}
			shFlight, err := buildServerHelloFlight(ch.SessionID)
			if err != nil {
				return queuedIncoming{}, false
			}
			helloSeq := th.Ack
			rcvEnd := th.Seq + uint32(len(payload))
			f = &serverFlow{
				localIP:           localIP,
				ifIndex:           ifIndex,
				sndNxt:            helloSeq + uint32(len(shFlight)),
				rcvNxt:            rcvEnd,
				tlsMode:           true,
				helloSeq:          helloSeq,
				serverHelloFlight: shFlight,
				lastSeen:          now.UnixNano(),
			}
			s.putFlow(peer, f)
			_ = s.sendRawSegment(peer, localIP, ifIndex, helloSeq, rcvEnd, FlagPSH|FlagACK, 0, shFlight)
			return queuedIncoming{}, false
		}

		// Case B: Plain Fake-TCP data packet
		var frames [][]byte
		ok := unframePlain(payload, func(pkt []byte) {
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			frames = append(frames, cp)
		})
		if !ok || len(frames) == 0 {
			return queuedIncoming{}, false
		}
		f = &serverFlow{
			localIP:  localIP,
			ifIndex:  ifIndex,
			sndNxt:   th.Ack,
			rcvNxt:   th.Seq + uint32(len(payload)),
			tlsMode:  false,
			lastSeen: now.UnixNano(),
		}
		s.putFlow(peer, f)
		return s.deliverFrames(peer, localIP, frames)
	}

	// 4. Existing flow
	f.mu.Lock()
	f.lastSeen = now.UnixNano()
	if localIP.IsValid() {
		f.localIP = localIP
		f.ifIndex = ifIndex
	}
	segEnd := th.Seq + uint32(len(payload))
	if seqAfter(segEnd, f.rcvNxt) {
		f.rcvNxt = segEnd
	}
	tlsMode := f.tlsMode

	// Retransmitted ClientHello (our ServerHello was lost on WAN): resend cached ServerHello flight.
	if tlsMode && len(f.serverHelloFlight) > 0 && payload[0] == tlsContentTypeHandshake {
		if _, isCH := parseClientHello(payload); isCH {
			sh := f.serverHelloFlight
			hSeq := f.helloSeq
			rNxt := f.rcvNxt
			lip := f.localIP
			ifi := f.ifIndex
			f.mu.Unlock()
			_ = s.sendRawSegment(peer, lip, ifi, hSeq, rNxt, FlagPSH|FlagACK, 0, sh)
			return queuedIncoming{}, false
		}
	}

	var frames [][]byte
	emit := func(pkt []byte) {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		frames = append(frames, cp)
	}
	var ok bool
	if tlsMode {
		ok = unframeTLSRecords(payload, &f.gotClientFinished, emit)
		if ok && len(frames) > 0 {
			f.serverHelloFlight = nil // handshake confirmed; free cached flight
		}
	} else {
		ok = unframePlain(payload, emit)
	}
	lip := f.localIP
	f.mu.Unlock()

	if !ok || len(frames) == 0 {
		return queuedIncoming{}, false
	}
	return s.deliverFrames(peer, lip, frames)
}

func (s *ServerPacketConn) deliverFrames(peer netip.AddrPort, localIP netip.Addr, frames [][]byte) (queuedIncoming, bool) {
	peerUDP := udpAddrFromAddrPort(peer)
	first := queuedIncoming{pkt: frames[0], src: peerUDP, localIP: localIP}
	for _, extra := range frames[1:] {
		s.groQueue = append(s.groQueue, queuedIncoming{pkt: extra, src: peerUDP, localIP: localIP})
	}
	return first, true
}

func (s *ServerPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) < MinPayloadSize {
		return 0, ErrPayloadTooSmall
	}
	if len(p) > MaxPayloadSize {
		return 0, ErrPayloadTooLarge
	}
	peer, ok := addrPortFromNetAddr(addr)
	if !ok {
		return 0, errors.New("faketcp: invalid peer address")
	}
	f := s.getFlow(peer)
	if f == nil {
		// Peer flow expired or reset; drop silently like an unreachable UDP peer.
		return len(p), nil
	}

	f.mu.Lock()
	tlsMode := f.tlsMode
	frameLen := PlainFrameHeaderLen + len(p)
	if tlsMode {
		frameLen = TLSRecordHeaderLen + len(p)
	}
	seq := f.sndNxt
	ack := f.rcvNxt
	localIP := f.localIP
	ifIndex := f.ifIndex
	f.sndNxt += uint32(frameLen)
	f.lastSeen = s.now().UnixNano()
	f.mu.Unlock()

	hdrOverhead := PlainFrameHeaderLen
	if tlsMode {
		hdrOverhead = TLSRecordHeaderLen
	}
	buf := make([]byte, TCPHeaderMinLen+hdrOverhead+len(p))
	var (
		n   int
		err error
	)
	if tlsMode {
		n, err = frameTLSRecord(buf[TCPHeaderMinLen:], p)
	} else {
		n, err = framePlain(buf[TCPHeaderMinLen:], p)
	}
	if err != nil {
		return 0, err
	}
	th := tcpHeader{
		SrcPort: s.raw.LocalPort(),
		DstPort: peer.Port(),
		Seq:     seq,
		Ack:     ack,
		Flags:   FlagPSH | FlagACK,
		Window:  DefaultWindowSize,
	}
	segLen := marshalTCP(buf, th, 0, buf[TCPHeaderMinLen:TCPHeaderMinLen+n], localIP, peer.Addr())
	if err := s.raw.WriteSegment(buf[:segLen], localIP, peer.Addr(), ifIndex); err != nil {
		return 0, err
	}
	return len(p), nil
}

// HasFlow reports whether addr currently maps to an active Fake-TCP client session.
func (s *ServerPacketConn) HasFlow(addr net.Addr) bool {
	peer, ok := addrPortFromNetAddr(addr)
	if !ok {
		return false
	}
	return s.getFlow(peer) != nil
}

func (s *ServerPacketConn) getFlow(peer netip.AddrPort) *serverFlow {
	s.flowsMu.RLock()
	f := s.flows[peer]
	s.flowsMu.RUnlock()
	return f
}

func (s *ServerPacketConn) putFlow(peer netip.AddrPort, f *serverFlow) {
	s.flowsMu.Lock()
	defer s.flowsMu.Unlock()
	if len(s.flows) >= serverMaxFlows {
		// Evict one arbitrary stale/oldest entry to bound memory strictly.
		var oldestKey netip.AddrPort
		var oldestTS int64
		first := true
		for k, v := range s.flows {
			v.mu.Lock()
			ts := v.lastSeen
			v.mu.Unlock()
			if first || ts < oldestTS {
				oldestKey = k
				oldestTS = ts
				first = false
			}
		}
		if !first {
			delete(s.flows, oldestKey)
		}
	}
	s.flows[peer] = f
}

func (s *ServerPacketConn) deleteFlow(peer netip.AddrPort) {
	s.flowsMu.Lock()
	delete(s.flows, peer)
	s.flowsMu.Unlock()
}

func (s *ServerPacketConn) computeSYNCookie(peer netip.AddrPort, localIP netip.Addr, bucket int64) uint32 {
	var buf [32 + 16 + 2 + 16 + 8]byte
	copy(buf[0:32], s.cookieSeed[:])
	p16 := peer.Addr().As16()
	copy(buf[32:48], p16[:])
	binary.BigEndian.PutUint16(buf[48:50], peer.Port())
	if localIP.IsValid() {
		l16 := localIP.As16()
		copy(buf[50:66], l16[:])
	}
	binary.BigEndian.PutUint64(buf[66:74], uint64(bucket))
	sum := sha256.Sum256(buf[:])
	return binary.BigEndian.Uint32(sum[:4])
}

func (s *ServerPacketConn) verifySYNCookie(peer netip.AddrPort, localIP netip.Addr, cookie uint32, now time.Time) bool {
	b := now.Unix() / synCookieBucketSeconds
	return cookie == s.computeSYNCookie(peer, localIP, b) ||
		cookie == s.computeSYNCookie(peer, localIP, b-1)
}

func (s *ServerPacketConn) sendRawSegment(peer netip.AddrPort, localIP netip.Addr, ifIndex int, seq, ack uint32, flags uint8, synMSS uint16, payload []byte) error {
	hdrLen := TCPHeaderMinLen
	if synMSS > 0 {
		hdrLen = TCPSYNHeaderLen
	}
	buf := make([]byte, hdrLen+len(payload))
	th := tcpHeader{
		SrcPort: s.raw.LocalPort(),
		DstPort: peer.Port(),
		Seq:     seq,
		Ack:     ack,
		Flags:   flags,
		Window:  DefaultWindowSize,
	}
	segLen := marshalTCP(buf, th, synMSS, payload, localIP, peer.Addr())
	return s.raw.WriteSegment(buf[:segLen], localIP, peer.Addr(), ifIndex)
}

func (s *ServerPacketConn) Close() error {
	s.closeOnce.Do(func() {
		close(s.closeCh)
	})
	return s.raw.Close()
}

func (s *ServerPacketConn) LocalAddr() net.Addr                { return s.raw.LocalAddr() }
func (s *ServerPacketConn) SetDeadline(t time.Time) error      { return s.raw.SetDeadline(t) }
func (s *ServerPacketConn) SetReadDeadline(t time.Time) error  { return s.raw.SetReadDeadline(t) }
func (s *ServerPacketConn) SetWriteDeadline(t time.Time) error { return s.raw.SetWriteDeadline(t) }
func (s *ServerPacketConn) SetReadBuffer(bytes int) error      { return s.raw.SetReadBuffer(bytes) }
func (s *ServerPacketConn) SetWriteBuffer(bytes int) error     { return s.raw.SetWriteBuffer(bytes) }

func netIPFromAddr(a netip.Addr) net.IP {
	if !a.IsValid() {
		return nil
	}
	return net.IP(a.Unmap().AsSlice())
}

// ---------------------------------------------------------------------------
// DualPacketConn: multiplexes mandatory UDP + Fake-TCP on a single server PacketConn

type dualPacket struct {
	buf        []byte
	n          int
	oob        []byte
	oobn       int
	addr       net.Addr
	localDst   net.IP
	allowRelay bool
	err        error
}

var _ net.PacketConn = (*DualPacketConn)(nil)

// DualPacketConn serves standard UDP QUIC and Fake-TCP QUIC simultaneously on one
// net.PacketConn. Outgoing packets to known Fake-TCP sessions take the Fake-TCP leg;
// all other destinations (including UDP clients and camouflage UDP decoy replies)
// take the UDP leg.
type DualPacketConn struct {
	udp net.PacketConn
	tcp *ServerPacketConn

	rxCh      chan *dualPacket
	bufPool   sync.Pool
	closeOnce sync.Once
	closeCh   chan struct{}

	deadlineMu   sync.Mutex
	readDeadline time.Time
	deadlineWake chan struct{}
}

// NewDualPacketConn creates a dual-transport PacketConn owning both udpConn and tcpConn.
func NewDualPacketConn(udpConn net.PacketConn, tcpConn *ServerPacketConn) *DualPacketConn {
	enableUDPPktInfoAndDF(udpConn)
	d := &DualPacketConn{
		udp:          udpConn,
		tcp:          tcpConn,
		rxCh:         make(chan *dualPacket, 512),
		closeCh:      make(chan struct{}),
		deadlineWake: make(chan struct{}),
		bufPool: sync.Pool{
			New: func() any {
				return make([]byte, 2048)
			},
		},
	}
	go d.readUDPLoop()
	go d.readTCPLoop()
	return d
}

func (d *DualPacketConn) readUDPLoop() {
	udpMsgReader, hasMsg := d.udp.(interface {
		ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	})
	for {
		buf := d.bufPool.Get().([]byte)
		var (
			n, oobn int
			oob     []byte
			addr    net.Addr
			err     error
		)
		if hasMsg {
			oob = make([]byte, 128)
			var uaddr *net.UDPAddr
			n, oobn, _, uaddr, err = udpMsgReader.ReadMsgUDP(buf, oob)
			if uaddr != nil {
				addr = uaddr
			}
		} else {
			n, addr, err = d.udp.ReadFrom(buf)
		}
		if err != nil {
			d.bufPool.Put(buf)
			select {
			case <-d.closeCh:
				return
			default:
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			select {
			case d.rxCh <- &dualPacket{err: err}:
			case <-d.closeCh:
			}
			return
		}
		pkt := &dualPacket{buf: buf, n: n, oob: oob, oobn: oobn, addr: addr, allowRelay: true}
		select {
		case d.rxCh <- pkt:
		case <-d.closeCh:
			d.bufPool.Put(buf)
			return
		}
	}
}

func (d *DualPacketConn) readTCPLoop() {
	for {
		buf := d.bufPool.Get().([]byte)
		n, addr, localDst, err := d.tcp.readFromInternal(buf)
		if err != nil {
			d.bufPool.Put(buf)
			select {
			case <-d.closeCh:
				return
			default:
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			select {
			case d.rxCh <- &dualPacket{err: err}:
			case <-d.closeCh:
			}
			return
		}
		pkt := &dualPacket{buf: buf, n: n, addr: addr, localDst: localDst, allowRelay: false}
		select {
		case d.rxCh <- pkt:
		case <-d.closeCh:
			d.bufPool.Put(buf)
			return
		}
	}
}

func (d *DualPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, _, addr, _, _, err := d.ReadFromWithInfo(p, nil)
	return n, addr, err
}

// ReadFromWithInfo delivers the received datagram together with any kernel PKTINFO
// control message, local arrival IP, and whether an unauthenticated packet may be
// relayed to a UDP decoy (true for UDP packets, false for Fake-TCP packets).
func (d *DualPacketConn) ReadFromWithInfo(p, oob []byte) (n, oobn int, addr net.Addr, localDst net.IP, allowDecoyRelay bool, err error) {
	for {
		d.deadlineMu.Lock()
		dl := d.readDeadline
		wake := d.deadlineWake
		d.deadlineMu.Unlock()

		var timerC <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, 0, nil, nil, false, syscallErrTimeout{}
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}

		select {
		case pkt := <-d.rxCh:
			if timer != nil {
				timer.Stop()
			}
			if pkt.err != nil {
				return 0, 0, nil, nil, false, pkt.err
			}
			n = copy(p, pkt.buf[:pkt.n])
			if len(oob) > 0 && pkt.oobn > 0 {
				oobn = copy(oob, pkt.oob[:pkt.oobn])
			}
			addr = pkt.addr
			localDst = pkt.localDst
			allowDecoyRelay = pkt.allowRelay
			d.bufPool.Put(pkt.buf)
			return n, oobn, addr, localDst, allowDecoyRelay, nil
		case <-timerC:
			return 0, 0, nil, nil, false, syscallErrTimeout{}
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-d.closeCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, 0, nil, nil, false, net.ErrClosed
		}
	}
}

func (d *DualPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if d.tcp.HasFlow(addr) {
		return d.tcp.WriteTo(p, addr)
	}
	return d.udp.WriteTo(p, addr)
}

// WriteMsgUDP forwards source-pinned decoy responses from camouflage.UDPRelay over
// the UDP leg when the underlying UDP socket supports it.
func (d *DualPacketConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if w, ok := d.udp.(interface {
		WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error)
	}); ok {
		return w.WriteMsgUDP(b, oob, addr)
	}
	n, err := d.udp.WriteTo(b, addr)
	return n, 0, err
}

func (d *DualPacketConn) Close() error {
	var err error
	d.closeOnce.Do(func() {
		close(d.closeCh)
		err = errors.Join(d.udp.Close(), d.tcp.Close())
	})
	return err
}

func (d *DualPacketConn) LocalAddr() net.Addr { return d.udp.LocalAddr() }

func (d *DualPacketConn) SetDeadline(t time.Time) error {
	_ = d.SetReadDeadline(t)
	return d.SetWriteDeadline(t)
}

func (d *DualPacketConn) SetReadDeadline(t time.Time) error {
	d.deadlineMu.Lock()
	d.readDeadline = t
	old := d.deadlineWake
	d.deadlineWake = make(chan struct{})
	close(old)
	d.deadlineMu.Unlock()
	return nil
}

func (d *DualPacketConn) SetWriteDeadline(t time.Time) error {
	return errors.Join(d.udp.SetWriteDeadline(t), d.tcp.SetWriteDeadline(t))
}

func (d *DualPacketConn) SetReadBuffer(bytes int) error {
	if sb, ok := d.udp.(interface{ SetReadBuffer(int) error }); ok {
		_ = sb.SetReadBuffer(bytes)
	}
	return d.tcp.SetReadBuffer(bytes)
}

func (d *DualPacketConn) SetWriteBuffer(bytes int) error {
	if sb, ok := d.udp.(interface{ SetWriteBuffer(int) error }); ok {
		_ = sb.SetWriteBuffer(bytes)
	}
	return d.tcp.SetWriteBuffer(bytes)
}

type syscallErrTimeout struct{}

func (syscallErrTimeout) Error() string   { return "i/o timeout" }
func (syscallErrTimeout) Timeout() bool   { return true }
func (syscallErrTimeout) Temporary() bool { return true }
