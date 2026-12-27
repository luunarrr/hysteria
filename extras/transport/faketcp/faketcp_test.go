package faketcp

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	hyClient "github.com/apernet/hysteria/core/v2/client"
	hyServer "github.com/apernet/hysteria/core/v2/server"
	camo "github.com/apernet/hysteria/extras/v2/camouflage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// Simulated raw IP/TCP switch for deterministic cross-platform testing

type rawWirePkt struct {
	seg   []byte
	srcIP netip.Addr
	dstIP netip.Addr
}

type memRawFabric struct {
	mu    sync.RWMutex
	peers map[netip.AddrPort]*memRawEndpoint

	filterMu sync.Mutex
	onSend   func(src, dst netip.AddrPort, seg []byte) [][]byte // nil = pass through; empty return = drop
}

func newMemRawFabric() *memRawFabric {
	return &memRawFabric{
		peers: make(map[netip.AddrPort]*memRawEndpoint),
	}
}

func (f *memRawFabric) setFilter(fn func(src, dst netip.AddrPort, seg []byte) [][]byte) {
	f.filterMu.Lock()
	f.onSend = fn
	f.filterMu.Unlock()
}

func (f *memRawFabric) endpoint(ipStr string, port uint16) *memRawEndpoint {
	ip := netip.MustParseAddr(ipStr).Unmap()
	ap := netip.AddrPortFrom(ip, port)
	ep := &memRawEndpoint{
		fabric:  f,
		ip:      ip,
		port:    port,
		rxCh:    make(chan rawWirePkt, 1024),
		closeCh: make(chan struct{}),
		wakeCh:  make(chan struct{}),
	}
	f.mu.Lock()
	f.peers[ap] = ep
	f.mu.Unlock()
	return ep
}

type memRawEndpoint struct {
	fabric    *memRawFabric
	ip        netip.Addr
	port      uint16
	rxCh      chan rawWirePkt
	closeOnce sync.Once
	closeCh   chan struct{}

	dlMu         sync.Mutex
	readDeadline time.Time
	wakeCh       chan struct{}
}

func (e *memRawEndpoint) ReadSegment(buf []byte) ([]byte, netip.Addr, netip.Addr, int, error) {
	for {
		e.dlMu.Lock()
		dl := e.readDeadline
		wake := e.wakeCh
		e.dlMu.Unlock()

		var timerC <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return nil, netip.Addr{}, netip.Addr{}, 0, syscallErrTimeout{}
			}
			timer = time.NewTimer(d)
			timerC = timer.C
		}

		select {
		case pkt := <-e.rxCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(buf, pkt.seg)
			return buf[:n], pkt.srcIP, pkt.dstIP, 1, nil
		case <-timerC:
			return nil, netip.Addr{}, netip.Addr{}, 0, syscallErrTimeout{}
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		case <-e.closeCh:
			if timer != nil {
				timer.Stop()
			}
			return nil, netip.Addr{}, netip.Addr{}, 0, net.ErrClosed
		}
	}
}

func (e *memRawEndpoint) WriteSegment(tcpSeg []byte, srcIP, dstIP netip.Addr, _ int) error {
	select {
	case <-e.closeCh:
		return net.ErrClosed
	default:
	}
	if len(tcpSeg) < TCPHeaderMinLen {
		return nil
	}
	if !srcIP.IsValid() {
		srcIP = e.ip
	}
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	srcPort := binary.BigEndian.Uint16(tcpSeg[0:2])
	dstPort := binary.BigEndian.Uint16(tcpSeg[2:4])
	srcAP := netip.AddrPortFrom(srcIP, srcPort)
	dstAP := netip.AddrPortFrom(dstIP, dstPort)

	cp := append([]byte(nil), tcpSeg...)
	outSegs := [][]byte{cp}

	e.fabric.filterMu.Lock()
	fn := e.fabric.onSend
	e.fabric.filterMu.Unlock()
	if fn != nil {
		outSegs = fn(srcAP, dstAP, cp)
	}

	e.fabric.mu.RLock()
	target := e.fabric.peers[dstAP]
	e.fabric.mu.RUnlock()
	if target == nil {
		return nil
	}
	for _, seg := range outSegs {
		select {
		case target.rxCh <- rawWirePkt{seg: seg, srcIP: srcIP, dstIP: dstIP}:
		case <-target.closeCh:
		default:
		}
	}
	return nil
}

func (e *memRawEndpoint) LocalAddr() *net.UDPAddr {
	return udpAddrFromAddrPort(netip.AddrPortFrom(e.ip, e.port))
}
func (e *memRawEndpoint) LocalIP() netip.Addr              { return e.ip }
func (e *memRawEndpoint) LocalPort() uint16                { return e.port }
func (e *memRawEndpoint) SetReadBuffer(int) error          { return nil }
func (e *memRawEndpoint) SetWriteBuffer(int) error         { return nil }
func (e *memRawEndpoint) SetWriteDeadline(time.Time) error { return nil }
func (e *memRawEndpoint) SetDeadline(t time.Time) error    { return e.SetReadDeadline(t) }
func (e *memRawEndpoint) SetReadDeadline(t time.Time) error {
	e.dlMu.Lock()
	e.readDeadline = t
	old := e.wakeCh
	e.wakeCh = make(chan struct{})
	close(old)
	e.dlMu.Unlock()
	return nil
}
func (e *memRawEndpoint) SyscallConn() (syscall.RawConn, error) { return noopRawConn{}, nil }
func (e *memRawEndpoint) Close() error {
	e.closeOnce.Do(func() {
		close(e.closeCh)
		e.fabric.mu.Lock()
		delete(e.fabric.peers, netip.AddrPortFrom(e.ip, e.port))
		e.fabric.mu.Unlock()
	})
	return nil
}

type noopRawConn struct{}

func (noopRawConn) Control(func(fd uintptr)) error           { return nil }
func (noopRawConn) Read(func(fd uintptr) (done bool)) error  { return nil }
func (noopRawConn) Write(func(fd uintptr) (done bool)) error { return nil }

// ---------------------------------------------------------------------------
// Unit tests: TCP codec, framing, GRO coalescing, and Fake-TLS 1.3

func TestTCPCodecAndChecksumsIPv4AndIPv6(t *testing.T) {
	for _, tc := range []struct {
		name  string
		srcIP netip.Addr
		dstIP netip.Addr
		mss   uint16
		body  []byte
	}{
		{"v4-syn", netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("203.0.113.20"), DefaultMSSv4, nil},
		{"v4-odd-data", netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("203.0.113.20"), 0, []byte("odd-length-payload-123")},
		{"v6-syn", netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), DefaultMSSv6, nil},
		{"v6-even-data", netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 0, []byte("even-length-1234")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := make([]byte, TCPSYNHeaderLen+len(tc.body))
			wantHdr := tcpHeader{
				SrcPort: 45123,
				DstPort: 443,
				Seq:     0xdeadbeef,
				Ack:     0x01020304,
				Flags:   FlagPSH | FlagACK,
				Window:  DefaultWindowSize,
			}
			n := marshalTCP(buf, wantHdr, tc.mss, tc.body, tc.srcIP, tc.dstIP)
			require.True(t, verifyTCPChecksum(tc.srcIP, tc.dstIP, buf[:n]))

			gotHdr, gotPayload, ok := parseTCP(buf[:n])
			require.True(t, ok)
			assert.Equal(t, wantHdr, gotHdr)
			if len(tc.body) == 0 {
				assert.Empty(t, gotPayload)
			} else {
				assert.Equal(t, tc.body, gotPayload)
			}

			// Flipping one bit must invalidate checksum.
			buf[n-1] ^= 0x01
			assert.False(t, verifyTCPChecksum(tc.srcIP, tc.dstIP, buf[:n]))
		})
	}
}

func TestPlainFramingAndGROUnframing(t *testing.T) {
	p1 := bytes.Repeat([]byte{0xaa, 0x55, 0x12, 0x34}, 10)
	p2 := bytes.Repeat([]byte{0xfe, 0xdc, 0xba, 0x98}, 25)
	p3 := []byte("0123456789abcdef")

	var coalesced []byte
	for _, p := range [][]byte{p1, p2, p3} {
		buf := make([]byte, PlainFrameHeaderLen+len(p))
		n, err := framePlain(buf, p)
		require.NoError(t, err)
		// Masked length must not equal raw big-endian length.
		assert.NotEqual(t, uint16(len(p)), binary.BigEndian.Uint16(buf[0:2]))
		coalesced = append(coalesced, buf[:n]...)
	}

	var got [][]byte
	ok := unframePlain(coalesced, func(pkt []byte) {
		got = append(got, append([]byte(nil), pkt...))
	})
	require.True(t, ok)
	require.Equal(t, [][]byte{p1, p2, p3}, got)

	// Non-FakeTCP HTTP probe must fail plain unframing cleanly.
	assert.False(t, unframePlain([]byte("GET / HTTP/1.1\r\nHost: www.bing.com\r\n\r\n"), func([]byte) {
		t.Fatal("must not emit frame on HTTP probe")
	}))
}

func TestFakeTLS13HandshakeAuthAndRecordFraming(t *testing.T) {
	psk := camo.DerivePSK("alice:hunter2")
	now := time.Unix(1700000000, 0)

	chBytes, err := buildClientHello("www.bing.com", psk, now)
	require.NoError(t, err)

	ch, ok := parseClientHello(chBytes)
	require.True(t, ok)
	assert.Equal(t, "www.bing.com", ch.SNI)
	assert.Len(t, ch.SessionID, 32)

	// Extract X25519 key_share from end of ClientHello and verify it is a genuine Curve25519 point.
	pubBytes := chBytes[len(chBytes)-32:]
	_, err = ecdh.X25519().NewPublicKey(pubBytes)
	require.NoError(t, err, "key_share must be a valid Curve25519 point")

	// Valid secret & adjacent bucket succeed; wrong secret or stale time fails.
	assert.True(t, verifyClientHelloAuth(ch, [][]byte{psk}, now.Add(25*time.Second)))
	assert.False(t, verifyClientHelloAuth(ch, [][]byte{camo.DerivePSK("wrong")}, now))
	assert.False(t, verifyClientHelloAuth(ch, [][]byte{psk}, now.Add(5*time.Minute)))

	shFlight, err := buildServerHelloFlight(ch.SessionID)
	require.NoError(t, err)
	assert.True(t, isServerHelloFlight(shFlight))

	// Coalesced [CCS + 53B ClientFinished] + [AppData(53B real QUIC)] + [AppData(120B real QUIC)]:
	// only the first 53B record immediately after CCS may be skipped; the second 53B real QUIC
	// packet must be delivered intact!
	finFlight, err := buildClientFinishedFlight()
	require.NoError(t, err)
	real53 := bytes.Repeat([]byte{0x42}, 53)
	real120 := bytes.Repeat([]byte{0x7b}, 120)
	f1 := make([]byte, TLSRecordHeaderLen+len(real53))
	_, err = frameTLSRecord(f1, real53)
	require.NoError(t, err)
	f2 := make([]byte, TLSRecordHeaderLen+len(real120))
	_, err = frameTLSRecord(f2, real120)
	require.NoError(t, err)

	combined := append(append(append([]byte(nil), finFlight...), f1...), f2...)
	skipDone := false
	var delivered [][]byte
	require.True(t, unframeTLSRecords(combined, &skipDone, func(pkt []byte) {
		delivered = append(delivered, append([]byte(nil), pkt...))
	}))
	assert.True(t, skipDone)
	require.Equal(t, [][]byte{real53, real120}, delivered)
}

func TestStatelessSYNFloodAndActiveProberRejection(t *testing.T) {
	fabric := newMemRawFabric()
	srvRaw := fabric.endpoint("203.0.113.1", 443)
	psk := camo.DerivePSK("alice:secret")
	srv := newServerWithRaw(srvRaw, ServerConfig{Secrets: [][]byte{psk}})
	defer srv.Close()

	// Drive ServerPacketConn receive loop in background.
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 2048)
		_, _, _ = srv.ReadFrom(buf)
	}()

	attackerIP := netip.MustParseAddr("198.51.100.99")
	dstIP := netip.MustParseAddr("203.0.113.1")
	attackerRaw := fabric.endpoint("198.51.100.99", 50000)
	defer attackerRaw.Close()

	// 1. Blast 1,000 spoofed SYNs: server must allocate zero flow entries.
	segBuf := make([]byte, TCPSYNHeaderLen)
	for i := 0; i < 1000; i++ {
		n := marshalTCP(segBuf, tcpHeader{
			SrcPort: uint16(10000 + i),
			DstPort: 443,
			Seq:     uint32(i * 100),
			Flags:   FlagSYN,
			Window:  65535,
		}, DefaultMSSv4, nil, attackerIP, dstIP)
		require.NoError(t, attackerRaw.WriteSegment(segBuf[:n], attackerIP, dstIP, 0))
	}

	// 2. Active prober completes real 3-way SYN -> SYN|ACK -> unauthenticated TLS ClientHello:
	// server must NOT emit a fake ServerHello and must NOT allocate a flow!
	n := marshalTCP(segBuf, tcpHeader{
		SrcPort: 50000,
		DstPort: 443,
		Seq:     1000,
		Flags:   FlagSYN,
		Window:  65535,
	}, DefaultMSSv4, nil, attackerIP, dstIP)
	require.NoError(t, attackerRaw.WriteSegment(segBuf[:n], attackerIP, dstIP, 0))

	rxBuf := make([]byte, 2048)
	require.NoError(t, attackerRaw.SetReadDeadline(time.Now().Add(time.Second)))
	synAckSeg, _, _, _, err := attackerRaw.ReadSegment(rxBuf)
	require.NoError(t, err)
	synAckHdr, _, ok := parseTCP(synAckSeg)
	require.True(t, ok)
	require.Equal(t, FlagSYN|FlagACK, synAckHdr.Flags&(FlagSYN|FlagACK))

	// Send unauthenticated ClientHello (wrong PSK)
	badCH, err := buildClientHello("www.bing.com", camo.DerivePSK("wrong:cred"), time.Now())
	require.NoError(t, err)
	probeSeg := make([]byte, TCPHeaderMinLen+len(badCH))
	pn := marshalTCP(probeSeg, tcpHeader{
		SrcPort: 50000,
		DstPort: 443,
		Seq:     1001,
		Ack:     synAckHdr.Seq + 1,
		Flags:   FlagPSH | FlagACK,
		Window:  65535,
	}, 0, badCH, attackerIP, dstIP)
	require.NoError(t, attackerRaw.WriteSegment(probeSeg[:pn], attackerIP, dstIP, 0))

	// Attacker must NOT receive any ServerHello response!
	require.NoError(t, attackerRaw.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
	_, _, _, _, err = attackerRaw.ReadSegment(rxBuf)
	require.Error(t, err)

	srv.flowsMu.RLock()
	flowCount := len(srv.flows)
	srv.flowsMu.RUnlock()
	assert.Zero(t, flowCount, "SYN flood and unauthenticated ClientHello probes must allocate 0 flows")
}

func TestFakeTCPGROSuperSegmentAndLossRecovery(t *testing.T) {
	for _, useFakeSNI := range []bool{false, true} {
		name := "plain"
		if useFakeSNI {
			name = "fake-sni"
		}
		t.Run(name, func(t *testing.T) {
			fabric := newMemRawFabric()
			psk := camo.DerivePSK("user:pass")

			srv := newServerWithRaw(fabric.endpoint("203.0.113.10", 443), ServerConfig{Secrets: [][]byte{psk}})
			defer srv.Close()

			cliCfg := ClientConfig{PSK: psk}
			if useFakeSNI {
				cliCfg.FakeSNI = "www.bing.com"
			}
			cli := newClientWithRaw(fabric.endpoint("198.51.100.20", 41000), cliCfg)
			defer cli.Close()

			// Drop the very first SYN and (for fake-sni) the very first ServerHello to test
			// 300ms handshake retry recovery under packet loss!
			var droppedSYN, droppedSH atomic.Bool
			fabric.setFilter(func(src, dst netip.AddrPort, seg []byte) [][]byte {
				th, payload, ok := parseTCP(seg)
				if !ok {
					return [][]byte{seg}
				}
				if th.Flags == FlagSYN && !droppedSYN.Swap(true) {
					return nil // drop first SYN
				}
				if useFakeSNI && len(payload) > 0 && isServerHelloFlight(payload) && !droppedSH.Swap(true) {
					return nil // drop first ServerHello
				}
				return [][]byte{seg}
			})

			srvAddr := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 443}
			msg1 := []byte("first-datagram-over-lossy-handshake")
			_, err := cli.WriteTo(msg1, srvAddr)
			require.NoError(t, err)

			rx := make([]byte, 2048)
			require.NoError(t, srv.SetReadDeadline(time.Now().Add(3*time.Second)))
			n, fromAddr, err := srv.ReadFrom(rx)
			require.NoError(t, err)
			assert.Equal(t, msg1, rx[:n])
			assert.Equal(t, "198.51.100.20:41000", fromAddr.String())

			// Now simulate NIC GRO / hypervisor RSC coalescing two server->client TCP data
			// segments into a single super-segment with recalculated TCP checksum!
			var heldSeg []byte
			fabric.setFilter(func(src, dst netip.AddrPort, seg []byte) [][]byte {
				th, payload, ok := parseTCP(seg)
				if !ok || src.Port() != 443 || len(payload) == 0 {
					return [][]byte{seg}
				}
				if heldSeg == nil {
					heldSeg = seg
					return nil
				}
				th1, p1, _ := parseTCP(heldSeg)
				combinedPayload := append(append([]byte(nil), p1...), payload...)
				super := make([]byte, TCPHeaderMinLen+len(combinedPayload))
				sn := marshalTCP(super, tcpHeader{
					SrcPort: th1.SrcPort,
					DstPort: th1.DstPort,
					Seq:     th1.Seq,
					Ack:     th.Ack,
					Flags:   FlagPSH | FlagACK,
					Window:  th.Window,
				}, 0, combinedPayload, src.Addr(), dst.Addr())
				heldSeg = nil
				return [][]byte{super[:sn]}
			})

			replyA := []byte("server-coalesced-reply-A-123456")
			replyB := []byte("server-coalesced-reply-B-789012")
			_, err = srv.WriteTo(replyA, fromAddr)
			require.NoError(t, err)
			_, err = srv.WriteTo(replyB, fromAddr)
			require.NoError(t, err)

			require.NoError(t, cli.SetReadDeadline(time.Now().Add(2*time.Second)))
			n1, _, err := cli.ReadFrom(rx)
			require.NoError(t, err)
			assert.Equal(t, replyA, rx[:n1])

			n2, _, err := cli.ReadFrom(rx)
			require.NoError(t, err)
			assert.Equal(t, replyB, rx[:n2])
		})
	}
}

func TestServerRestartRSTRecoveryAndBlindRSTRejection(t *testing.T) {
	fabric := newMemRawFabric()
	srvAddr := &net.UDPAddr{IP: net.ParseIP("203.0.113.50"), Port: 443}

	srv1 := newServerWithRaw(fabric.endpoint("203.0.113.50", 443), ServerConfig{})
	cli := newClientWithRaw(fabric.endpoint("198.51.100.60", 42000), ClientConfig{})
	defer cli.Close()

	// Drive client ReadFrom continuously (as quic-go does).
	clientRxCh := make(chan []byte, 8)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := cli.ReadFrom(buf)
			if err != nil {
				return
			}
			clientRxCh <- append([]byte(nil), buf[:n]...)
		}
	}()

	_, err := cli.WriteTo([]byte("hello-server-1"), srvAddr)
	require.NoError(t, err)

	buf := make([]byte, 2048)
	require.NoError(t, srv1.SetReadDeadline(time.Now().Add(2*time.Second)))
	n, peerAddr, err := srv1.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, "hello-server-1", string(buf[:n]))

	// Inject an off-path blind spoofed RST with bogus Seq/Ack: client must ignore it!
	cli.mu.Lock()
	farOutSeq := cli.rcvNxt + 50_000_000
	cli.mu.Unlock()
	spoofSeg := make([]byte, TCPHeaderMinLen)
	sn := marshalTCP(spoofSeg, tcpHeader{
		SrcPort: 443,
		DstPort: 42000,
		Seq:     farOutSeq,
		Flags:   FlagRST,
		Window:  0,
	}, 0, nil, netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("198.51.100.60"))
	fabric.mu.RLock()
	cliEP := fabric.peers[netip.MustParseAddrPort("198.51.100.60:42000")]
	fabric.mu.RUnlock()
	cliEP.rxCh <- rawWirePkt{seg: spoofSeg[:sn], srcIP: netip.MustParseAddr("203.0.113.50"), dstIP: netip.MustParseAddr("198.51.100.60")}
	time.Sleep(30 * time.Millisecond)

	cli.mu.Lock()
	assert.Equal(t, clientStateEstablished, cli.state, "blind out-of-window RST must not reset client state")
	cli.mu.Unlock()

	// Restart server (new cookieSeed, empty flow table).
	_ = srv1.Close()
	srv2 := newServerWithRaw(fabric.endpoint("203.0.113.50", 443), ServerConfig{})
	defer srv2.Close()

	srv2RxCh := make(chan []byte, 4)
	go func() {
		b := make([]byte, 2048)
		for {
			rn, raddr, rerr := srv2.ReadFrom(b)
			if rerr != nil {
				return
			}
			srv2RxCh <- append([]byte(nil), b[:rn]...)
			_, _ = srv2.WriteTo([]byte("welcome-from-server-2"), raddr)
		}
	}()

	// First packet after server restart hits srv2 with old cookie -> srv2 emits RST -> client resets.
	_, err = cli.WriteTo([]byte("stale-packet-triggers-rst"), srvAddr)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		cli.mu.Lock()
		defer cli.mu.Unlock()
		return cli.state == clientStateIdle
	}, time.Second, 10*time.Millisecond)

	// Next WriteTo automatically performs a fresh 3-way handshake and reaches srv2!
	_, err = cli.WriteTo([]byte("reconnected-to-server-2"), srvAddr)
	require.NoError(t, err)

	select {
	case got := <-srv2RxCh:
		assert.Equal(t, "reconnected-to-server-2", string(got))
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server 2 to receive reconnected datagram")
	}
	select {
	case reply := <-clientRxCh:
		assert.Equal(t, "welcome-from-server-2", string(reply))
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for client to receive reply from server 2")
	}
	_ = peerAddr
}

// ---------------------------------------------------------------------------
// End-to-end Hysteria2 + QUIC + DualPacketConn + Camouflage + Fake-SNI test

type passAuthenticator struct{}

func (passAuthenticator) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	if auth == "alice:wonderland" {
		return true, "alice"
	}
	return false, ""
}

type pipeEchoOutbound struct{}

func (pipeEchoOutbound) TCP(_ *hyServer.RequestInfo, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		_, _ = io.Copy(c2, c2)
	}()
	return c1, nil
}

func (pipeEchoOutbound) UDP(_ *hyServer.RequestInfo, _ string) (hyServer.UDPConn, error) {
	return nil, errors.New("udp disabled in test")
}
func (pipeEchoOutbound) CheckUDP(_ *hyServer.RequestInfo, _ string) error { return nil }

// memUDPFabric provides an in-memory net.PacketConn mesh so full QUIC + Hysteria2
// integration tests execute deterministically even in sandboxed environments that
// forbid OS loopback sendmsg/sendto syscalls.
type memUDPFabric struct {
	mu    sync.RWMutex
	conns map[string]*memUDPPacketConn
}

func newMemUDPFabric() *memUDPFabric {
	return &memUDPFabric{conns: make(map[string]*memUDPPacketConn)}
}

func (f *memUDPFabric) listen(ip string, port int) *memUDPPacketConn {
	uaddr := &net.UDPAddr{IP: net.ParseIP(ip), Port: port}
	c := &memUDPPacketConn{
		fabric:  f,
		addr:    uaddr,
		rxCh:    make(chan memUDPPkt, 512),
		closeCh: make(chan struct{}),
		wakeCh:  make(chan struct{}),
	}
	f.mu.Lock()
	f.conns[uaddr.String()] = c
	f.mu.Unlock()
	return c
}

type memUDPPkt struct {
	data []byte
	from *net.UDPAddr
}

type memUDPPacketConn struct {
	fabric    *memUDPFabric
	addr      *net.UDPAddr
	rxCh      chan memUDPPkt
	closeOnce sync.Once
	closeCh   chan struct{}

	dlMu         sync.Mutex
	readDeadline time.Time
	wakeCh       chan struct{}
}

func (c *memUDPPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.dlMu.Lock()
		dl := c.readDeadline
		wake := c.wakeCh
		c.dlMu.Unlock()

		var timerC <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, nil, syscallErrTimeout{}
			}
			timer = time.NewTimer(d)
			timerC = timer.C
		}

		select {
		case pkt := <-c.rxCh:
			if timer != nil {
				timer.Stop()
			}
			return copy(p, pkt.data), pkt.from, nil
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

func (c *memUDPPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closeCh:
		return 0, net.ErrClosed
	default:
	}
	c.fabric.mu.RLock()
	dst := c.fabric.conns[addr.String()]
	c.fabric.mu.RUnlock()
	if dst != nil {
		cp := append([]byte(nil), p...)
		select {
		case dst.rxCh <- memUDPPkt{data: cp, from: c.addr}:
		case <-dst.closeCh:
		default:
		}
	}
	return len(p), nil
}

func (c *memUDPPacketConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closeCh)
		c.fabric.mu.Lock()
		delete(c.fabric.conns, c.addr.String())
		c.fabric.mu.Unlock()
	})
	return nil
}

func (c *memUDPPacketConn) LocalAddr() net.Addr              { return c.addr }
func (c *memUDPPacketConn) SetWriteDeadline(time.Time) error { return nil }
func (c *memUDPPacketConn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *memUDPPacketConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDeadline = t
	old := c.wakeCh
	c.wakeCh = make(chan struct{})
	close(old)
	c.dlMu.Unlock()
	return nil
}

func generateSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"lac.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestEndToEndHysteria2DualServerWithUDPPlainFakeTCPAndFakeSNI(t *testing.T) {
	udpFabric := newMemUDPFabric()
	const udpPort uint16 = 18443
	udpSrvConn := udpFabric.listen("203.0.113.1", int(udpPort))

	psk := camo.DerivePSK("alice:wonderland")
	fabric := newMemRawFabric()
	ftSrv := newServerWithRaw(fabric.endpoint("203.0.113.1", udpPort), ServerConfig{Secrets: [][]byte{psk}})
	dualConn := NewDualPacketConn(udpSrvConn, ftSrv)

	var relayedReasons sync.Map
	camoConn := camo.WrapPacketConn(dualConn, camo.FilterConfig{
		Secrets:   map[string][]byte{"alice": psk},
		ServerIPs: []net.IP{net.IPv4(203, 0, 113, 1)},
		RelayFunc: func(srcAddr net.Addr, reason string) {
			relayedReasons.Store(srcAddr.String(), reason)
		},
	})

	cert := generateSelfSignedCert(t)
	srv, err := hyServer.NewServer(&hyServer.Config{
		TLSConfig:     hyServer.TLSConfig{Certificates: []tls.Certificate{cert}},
		Conn:          camoConn,
		Authenticator: passAuthenticator{},
		Outbound:      pipeEchoOutbound{},
		DisableUDP:    true,
	})
	require.NoError(t, err)
	defer srv.Close()
	go func() { _ = srv.Serve() }()

	serverAddr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: int(udpPort)}

	// Verify all 3 client modes simultaneously against the single Dual + Camouflage server!
	modes := []struct {
		name    string
		factory func(port uint16) hyClient.ConnFactory
	}{
		{
			name: "mandatory-udp",
			factory: func(port uint16) hyClient.ConnFactory {
				return testConnFactory(func() (net.PacketConn, error) {
					return udpFabric.listen("198.51.100.10", int(port)), nil
				})
			},
		},
		{
			name: "plain-faketcp",
			factory: func(port uint16) hyClient.ConnFactory {
				return testConnFactory(func() (net.PacketConn, error) {
					return newClientWithRaw(fabric.endpoint("198.51.100.11", port), ClientConfig{}), nil
				})
			},
		},
		{
			name: "faketcp-with-fake-sni",
			factory: func(port uint16) hyClient.ConnFactory {
				return testConnFactory(func() (net.PacketConn, error) {
					return newClientWithRaw(fabric.endpoint("198.51.100.12", port), ClientConfig{
						FakeSNI: "www.bing.com",
						PSK:     psk,
					}), nil
				})
			},
		},
	}

	for i, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			dcid, err := camo.GenerateDCID(psk, net.IPv4(203, 0, 113, 1), 0)
			require.NoError(t, err)

			c, _, err := hyClient.NewClient(&hyClient.Config{
				ServerAddr:  serverAddr,
				Auth:        "alice:wonderland",
				ConnFactory: m.factory(uint16(45000 + i)),
				TLSConfig: hyClient.TLSConfig{
					ServerName:         "lac.example.com",
					InsecureSkipVerify: true,
				},
				QUICConfig: hyClient.QUICConfig{
					InitialDestConnectionID: dcid,
					DisableGSO:              true,
				},
			})
			require.NoError(t, err)
			defer c.Close()

			stream, err := c.TCP("echo.target:80")
			require.NoError(t, err)
			defer stream.Close()

			payload := []byte("roundtrip-over-" + m.name)
			_, err = stream.Write(payload)
			require.NoError(t, err)

			got := make([]byte, len(payload))
			_, err = io.ReadFull(stream, got)
			require.NoError(t, err)
			assert.Equal(t, payload, got)
		})
	}

	// Verify DualPacketConnReadFromWithInfo reports allowDecoyRelay=false for Fake-TCP
	// and allowDecoyRelay=true for UDP!
	rawUDP := udpFabric.listen("203.0.113.2", 19443)
	rawFT := newServerWithRaw(fabric.endpoint("203.0.113.2", 19443), ServerConfig{})
	infoDual := NewDualPacketConn(rawUDP, rawFT)
	defer infoDual.Close()
	infoTarget := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 2), Port: 19443}

	rogueFT := newClientWithRaw(fabric.endpoint("198.51.100.90", 49999), ClientConfig{})
	defer rogueFT.Close()
	_, err = rogueFT.WriteTo([]byte("unauthenticated-faketcp-probe-payload"), infoTarget)
	require.NoError(t, err)

	pBuf := make([]byte, 2048)
	oobBuf := make([]byte, 128)
	require.NoError(t, infoDual.SetReadDeadline(time.Now().Add(2*time.Second)))
	n, _, src, localDst, allowRelay, err := infoDual.ReadFromWithInfo(pBuf, oobBuf)
	require.NoError(t, err)
	assert.Equal(t, "unauthenticated-faketcp-probe-payload", string(pBuf[:n]))
	assert.Equal(t, "198.51.100.90:49999", src.String())
	assert.True(t, localDst.Equal(net.IPv4(203, 0, 113, 2)), "Fake-TCP leg should report exact local destination IP")
	assert.False(t, allowRelay, "Fake-TCP packet must set allowDecoyRelay=false")

	rogueUDP := udpFabric.listen("198.51.100.91", 49998)
	defer rogueUDP.Close()
	_, err = rogueUDP.WriteTo([]byte("unauthenticated-udp-probe"), infoTarget)
	require.NoError(t, err)
	n, _, src, _, allowRelay, err = infoDual.ReadFromWithInfo(pBuf, oobBuf)
	require.NoError(t, err)
	assert.Equal(t, "unauthenticated-udp-probe", string(pBuf[:n]))
	assert.Equal(t, "198.51.100.91:49998", src.String())
	assert.True(t, allowRelay, "UDP packet must set allowDecoyRelay=true")
}

type testConnFactory func() (net.PacketConn, error)

func (f testConnFactory) New(net.Addr) (net.PacketConn, error) { return f() }
