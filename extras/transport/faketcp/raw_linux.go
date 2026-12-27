//go:build linux

package faketcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// linuxRawConn implements rawTCPConn over an *net.IPConn ("ip4:tcp" or "ip6:tcp")
// paired with a dummy *net.TCPListener holding a 1-instruction drop-all cBPF filter.
// That listener reserves the local TCP port in inet_hashinfo and drops packets inside
// tcp_filter() before TCP_LISTEN processing, preventing kernel RSTs and SYN|ACKs
// with zero iptables/nftables rules.
type linuxRawConn struct {
	ipConn     *net.IPConn
	guardLn    net.Listener
	localAddr  *net.UDPAddr
	localIP    netip.Addr
	localPort  uint16
	isIPv6     bool
	isWildcard bool
}

func openClientRawConn(serverHint net.Addr, ctrl RawSocketControl) (rawTCPConn, error) {
	hintIP, isIPv6, err := extractHintIP(serverHint)
	if err != nil {
		return nil, err
	}
	localIP, err := discoverRoutedLocalIP(hintIP, isIPv6, ctrl)
	if err != nil {
		return nil, err
	}

	tcpNet := "tcp4"
	ipNet := "ip4:tcp"
	if isIPv6 {
		tcpNet = "tcp6"
		ipNet = "ip6:tcp"
	}

	guardLn, localPort, err := openGuardListener(tcpNet, localIP, 0, isIPv6, ctrl)
	if err != nil {
		return nil, err
	}

	ipConn, err := openRawIPSocket(ipNet, localIP, localPort, isIPv6, false, ctrl)
	if err != nil {
		_ = guardLn.Close()
		return nil, err
	}

	return &linuxRawConn{
		ipConn:     ipConn,
		guardLn:    guardLn,
		localAddr:  udpAddrFromAddrPort(netip.AddrPortFrom(localIP, localPort)),
		localIP:    localIP,
		localPort:  localPort,
		isIPv6:     isIPv6,
		isWildcard: false,
	}, nil
}

func openServerRawConn(listenAddr *net.UDPAddr) (rawTCPConn, error) {
	if listenAddr == nil || listenAddr.Port <= 0 || listenAddr.Port > 65535 {
		return nil, errors.New("faketcp: server listen port must be explicitly specified (1-65535)")
	}
	port := uint16(listenAddr.Port)

	// Explicit single-family bind
	if listenAddr.IP != nil && !listenAddr.IP.IsUnspecified() {
		ip, ok := netip.AddrFromSlice(listenAddr.IP)
		if !ok {
			return nil, fmt.Errorf("faketcp: invalid listen IP %v", listenAddr.IP)
		}
		ip = ip.Unmap()
		return openSingleServerFamily(ip, port, ip.Is6(), false)
	}
	if listenAddr.IP != nil && listenAddr.IP.To4() != nil {
		// Explicit 0.0.0.0:<port>
		return openSingleServerFamily(netip.IPv4Unspecified(), port, false, true)
	}

	// Wildcard (":<port>" or "[::]:<port>"): open IPv4 + IPv6 raw sockets so dual-stack
	// hosts serve both families seamlessly, degrading cleanly if IPv6 is disabled.
	v4Conn, err4 := openSingleServerFamily(netip.IPv4Unspecified(), port, false, true)
	v6Conn, err6 := openSingleServerFamily(netip.IPv6Unspecified(), port, true, true)
	switch {
	case err4 == nil && err6 == nil:
		return newDualFamilyServerRaw(v4Conn, v6Conn, listenAddr, port), nil
	case err4 == nil:
		return v4Conn, nil
	case err6 == nil:
		return v6Conn, nil
	default:
		return nil, errors.Join(err4, err6)
	}
}

func openSingleServerFamily(bindIP netip.Addr, port uint16, isIPv6, wildcard bool) (*linuxRawConn, error) {
	tcpNet := "tcp4"
	ipNet := "ip4:tcp"
	if isIPv6 {
		tcpNet = "tcp6"
		ipNet = "ip6:tcp"
	}
	guardLn, actualPort, err := openGuardListener(tcpNet, bindIP, port, isIPv6, nil)
	if err != nil {
		return nil, err
	}
	ipConn, err := openRawIPSocket(ipNet, bindIP, actualPort, isIPv6, wildcard, nil)
	if err != nil {
		_ = guardLn.Close()
		return nil, err
	}
	return &linuxRawConn{
		ipConn:     ipConn,
		guardLn:    guardLn,
		localAddr:  udpAddrFromAddrPort(netip.AddrPortFrom(bindIP, actualPort)),
		localIP:    bindIP,
		localPort:  actualPort,
		isIPv6:     isIPv6,
		isWildcard: wildcard,
	}, nil
}

func openGuardListener(tcpNet string, bindIP netip.Addr, port uint16, isIPv6 bool, ctrl RawSocketControl) (net.Listener, uint16, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			if ctrl != nil {
				if err := ctrl(c); err != nil {
					return err
				}
			}
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if isIPv6 {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
				}
				// Attach 1-instruction drop-all cBPF filter before bind/listen so
				// tcp_filter() drops all arriving packets inside tcp_v4_rcv/tcp_v6_rcv.
				drop := [1]unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: 0}}
				sockErr = unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
					Len:    1,
					Filter: &drop[0],
				})
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	addrStr := net.JoinHostPort(bindIP.String(), strconv.Itoa(int(port)))
	ln, err := lc.Listen(context.Background(), tcpNet, addrStr)
	if err != nil {
		return nil, 0, fmt.Errorf("faketcp: failed to bind TCP port guard on %s: %w", addrStr, err)
	}
	actualPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	return ln, actualPort, nil
}

func openRawIPSocket(ipNet string, bindIP netip.Addr, localPort uint16, isIPv6, wildcard bool, ctrl RawSocketControl) (*net.IPConn, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			if ctrl != nil {
				if err := ctrl(c); err != nil {
					return err
				}
			}
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if isIPv6 {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
					if wildcard {
						_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
					}
					sockErr = attachIPv6PortBPF(int(fd), localPort)
				} else {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
					if wildcard {
						_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
					}
					sockErr = attachIPv4PortBPF(int(fd), localPort)
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	bindStr := bindIP.String()
	pc, err := lc.ListenPacket(context.Background(), ipNet, bindStr)
	if err != nil {
		return nil, fmt.Errorf("faketcp: failed to open raw TCP socket (%s %s, requires CAP_NET_RAW): %w", ipNet, bindStr, err)
	}
	return pc.(*net.IPConn), nil
}

// attachIPv4PortBPF filters an IPv4 SOCK_RAW (IPPROTO_TCP) socket in kernel space to
// deliver only non-fragmented packets whose TCP destination port equals localPort.
func attachIPv4PortBPF(fd int, localPort uint16) error {
	prog := [7]unix.SockFilter{
		// A = iph.frag_off (offset 6, 16-bit)
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 6},
		// if (A & 0x1fff) != 0 -> drop (insn 5)
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: 0x1fff, Jt: 3, Jf: 0},
		// X = (iph[0] & 0x0f) * 4
		{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 0},
		// A = tcp.dst_port (offset X + 2, 16-bit)
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 2},
		// if A == localPort -> accept (insn 6), else drop (insn 5)
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(localPort), Jt: 1, Jf: 0},
		// insn 5: drop
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
		// insn 6: accept full packet (including 64 KiB GRO super-segments)
		{Code: unix.BPF_RET | unix.BPF_K, K: 0x40000},
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
		Len:    uint16(len(prog)),
		Filter: &prog[0],
	})
}

// attachIPv6PortBPF filters an IPv6 SOCK_RAW (IPPROTO_TCP) socket where skb->data in
// rawv6_rcv starts directly at the TCP transport header.
func attachIPv6PortBPF(fd int, localPort uint16) error {
	prog := [4]unix.SockFilter{
		// A = tcp.dst_port (offset 2, 16-bit)
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 2},
		// if A == localPort -> accept (insn 3), else drop (insn 2)
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(localPort), Jt: 1, Jf: 0},
		// insn 2: drop
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
		// insn 3: accept
		{Code: unix.BPF_RET | unix.BPF_K, K: 0x40000},
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
		Len:    uint16(len(prog)),
		Filter: &prog[0],
	})
}

func (c *linuxRawConn) ReadSegment(buf []byte) (tcpSeg []byte, srcIP, dstIP netip.Addr, ifIndex int, err error) {
	var oobBuf [128]byte
	for {
		n, oobn, _, raddr, rerr := c.ipConn.ReadMsgIP(buf, oobBuf[:])
		if rerr != nil {
			return nil, netip.Addr{}, netip.Addr{}, 0, rerr
		}
		if !c.isIPv6 {
			// ReadMsgIP on ip4:tcp retains the IPv4 header at buf[0:ihl].
			if n < 20+TCPHeaderMinLen || buf[0]>>4 != 4 {
				continue
			}
			ihl := int(buf[0]&0x0f) * 4
			if ihl < 20 || n < ihl+TCPHeaderMinLen {
				continue
			}
			srcIP, _ = netip.AddrFromSlice(buf[12:16])
			dstIP, _ = netip.AddrFromSlice(buf[16:20])
			if oobn > 0 {
				var cm ipv4.ControlMessage
				if cm.Parse(oobBuf[:oobn]) == nil {
					ifIndex = cm.IfIndex
				}
			}
			return buf[ihl:n], srcIP.Unmap(), dstIP.Unmap(), ifIndex, nil
		}

		// ReadMsgIP on ip6:tcp starts directly at the TCP header.
		if n < TCPHeaderMinLen || raddr == nil {
			continue
		}
		srcIP, _ = netip.AddrFromSlice(raddr.IP)
		dstIP = c.localIP
		if oobn > 0 {
			var cm ipv6.ControlMessage
			if cm.Parse(oobBuf[:oobn]) == nil {
				if ip, ok := netip.AddrFromSlice(cm.Dst); ok {
					dstIP = ip
				}
				ifIndex = cm.IfIndex
			}
		}
		return buf[:n], srcIP.Unmap(), dstIP.Unmap(), ifIndex, nil
	}
}

func (c *linuxRawConn) WriteSegment(tcpSeg []byte, srcIP, dstIP netip.Addr, ifIndex int) error {
	dstIP = dstIP.Unmap()
	raddr := &net.IPAddr{IP: net.IP(dstIP.AsSlice())}
	if c.isWildcard && srcIP.IsValid() {
		srcIP = srcIP.Unmap()
		var oob []byte
		if !c.isIPv6 && srcIP.Is4() {
			oob = (&ipv4.ControlMessage{Src: net.IP(srcIP.AsSlice()), IfIndex: ifIndex}).Marshal()
		} else if c.isIPv6 && srcIP.Is6() {
			oob = (&ipv6.ControlMessage{Src: net.IP(srcIP.AsSlice()), IfIndex: ifIndex}).Marshal()
		}
		if len(oob) > 0 {
			_, _, err := c.ipConn.WriteMsgIP(tcpSeg, oob, raddr)
			return err
		}
	}
	_, err := c.ipConn.WriteToIP(tcpSeg, raddr)
	return err
}

func (c *linuxRawConn) LocalAddr() *net.UDPAddr           { return c.localAddr }
func (c *linuxRawConn) LocalIP() netip.Addr               { return c.localIP }
func (c *linuxRawConn) LocalPort() uint16                 { return c.localPort }
func (c *linuxRawConn) SetDeadline(t time.Time) error     { return c.ipConn.SetDeadline(t) }
func (c *linuxRawConn) SetReadDeadline(t time.Time) error { return c.ipConn.SetReadDeadline(t) }
func (c *linuxRawConn) SetWriteDeadline(t time.Time) error {
	return c.ipConn.SetWriteDeadline(t)
}
func (c *linuxRawConn) SetReadBuffer(bytes int) error  { return c.ipConn.SetReadBuffer(bytes) }
func (c *linuxRawConn) SetWriteBuffer(bytes int) error { return c.ipConn.SetWriteBuffer(bytes) }
func (c *linuxRawConn) SyscallConn() (syscall.RawConn, error) {
	return c.ipConn.SyscallConn()
}

func (c *linuxRawConn) Close() error {
	return errors.Join(c.ipConn.Close(), c.guardLn.Close())
}

// ---------------------------------------------------------------------------
// Dual-family wildcard server adapter (0.0.0.0 + [::] on one ServerPacketConn)

type rawSegMsg struct {
	buf     []byte
	n       int
	srcIP   netip.Addr
	dstIP   netip.Addr
	ifIndex int
	err     error
}

type dualFamilyServerRaw struct {
	v4        *linuxRawConn
	v6        *linuxRawConn
	localAddr *net.UDPAddr
	port      uint16
	rxCh      chan *rawSegMsg
	pool      sync.Pool
	closeOnce sync.Once
	closeCh   chan struct{}

	deadlineMu   sync.Mutex
	readDeadline time.Time
	deadlineWake chan struct{}
}

func newDualFamilyServerRaw(v4, v6 *linuxRawConn, listenAddr *net.UDPAddr, port uint16) *dualFamilyServerRaw {
	d := &dualFamilyServerRaw{
		v4:           v4,
		v6:           v6,
		localAddr:    &net.UDPAddr{IP: listenAddr.IP, Port: int(port)},
		port:         port,
		rxCh:         make(chan *rawSegMsg, 512),
		closeCh:      make(chan struct{}),
		deadlineWake: make(chan struct{}),
		pool: sync.Pool{
			New: func() any {
				return make([]byte, rawReadBufSize)
			},
		},
	}
	go d.pump(v4)
	go d.pump(v6)
	return d
}

func (d *dualFamilyServerRaw) pump(rc *linuxRawConn) {
	for {
		buf := d.pool.Get().([]byte)
		seg, srcIP, dstIP, ifIndex, err := rc.ReadSegment(buf)
		if err != nil {
			d.pool.Put(buf)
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
			case d.rxCh <- &rawSegMsg{err: err}:
			case <-d.closeCh:
			}
			return
		}
		// Shift segment to start of pooled buffer if IPv4 header was skipped.
		n := len(seg)
		if len(seg) > 0 && &seg[0] != &buf[0] {
			copy(buf[:n], seg)
		}
		select {
		case d.rxCh <- &rawSegMsg{buf: buf, n: n, srcIP: srcIP, dstIP: dstIP, ifIndex: ifIndex}:
		case <-d.closeCh:
			d.pool.Put(buf)
			return
		}
	}
}

func (d *dualFamilyServerRaw) ReadSegment(buf []byte) ([]byte, netip.Addr, netip.Addr, int, error) {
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
				return nil, netip.Addr{}, netip.Addr{}, 0, syscallErrTimeout{}
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}

		select {
		case m := <-d.rxCh:
			if timer != nil {
				timer.Stop()
			}
			if m.err != nil {
				return nil, netip.Addr{}, netip.Addr{}, 0, m.err
			}
			n := copy(buf, m.buf[:m.n])
			d.pool.Put(m.buf)
			return buf[:n], m.srcIP, m.dstIP, m.ifIndex, nil
		case <-timerC:
			return nil, netip.Addr{}, netip.Addr{}, 0, syscallErrTimeout{}
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		case <-d.closeCh:
			if timer != nil {
				timer.Stop()
			}
			return nil, netip.Addr{}, netip.Addr{}, 0, net.ErrClosed
		}
	}
}

func (d *dualFamilyServerRaw) WriteSegment(tcpSeg []byte, srcIP, dstIP netip.Addr, ifIndex int) error {
	if dstIP.Unmap().Is6() {
		return d.v6.WriteSegment(tcpSeg, srcIP, dstIP, ifIndex)
	}
	return d.v4.WriteSegment(tcpSeg, srcIP, dstIP, ifIndex)
}

func (d *dualFamilyServerRaw) LocalAddr() *net.UDPAddr { return d.localAddr }
func (d *dualFamilyServerRaw) LocalIP() netip.Addr     { return netip.Addr{} }
func (d *dualFamilyServerRaw) LocalPort() uint16       { return d.port }

func (d *dualFamilyServerRaw) SetDeadline(t time.Time) error {
	_ = d.SetReadDeadline(t)
	return d.SetWriteDeadline(t)
}

func (d *dualFamilyServerRaw) SetReadDeadline(t time.Time) error {
	d.deadlineMu.Lock()
	d.readDeadline = t
	old := d.deadlineWake
	d.deadlineWake = make(chan struct{})
	close(old)
	d.deadlineMu.Unlock()
	return nil
}

func (d *dualFamilyServerRaw) SetWriteDeadline(t time.Time) error {
	return errors.Join(d.v4.SetWriteDeadline(t), d.v6.SetWriteDeadline(t))
}

func (d *dualFamilyServerRaw) SetReadBuffer(bytes int) error {
	return errors.Join(d.v4.SetReadBuffer(bytes), d.v6.SetReadBuffer(bytes))
}

func (d *dualFamilyServerRaw) SetWriteBuffer(bytes int) error {
	return errors.Join(d.v4.SetWriteBuffer(bytes), d.v6.SetWriteBuffer(bytes))
}

func (d *dualFamilyServerRaw) SyscallConn() (syscall.RawConn, error) {
	return d.v4.SyscallConn()
}

func (d *dualFamilyServerRaw) Close() error {
	var err error
	d.closeOnce.Do(func() {
		close(d.closeCh)
		err = errors.Join(d.v4.Close(), d.v6.Close())
	})
	return err
}

// ---------------------------------------------------------------------------
// Helpers

func extractHintIP(serverHint net.Addr) (netip.Addr, bool, error) {
	if serverHint == nil {
		return netip.MustParseAddr("1.1.1.1"), false, nil
	}
	if ua, ok := serverHint.(*net.UDPAddr); ok && ua != nil && len(ua.IP) > 0 {
		if ip, ok := netip.AddrFromSlice(ua.IP); ok {
			ip = ip.Unmap()
			return ip, ip.Is6(), nil
		}
	}
	host, _, err := net.SplitHostPort(serverHint.String())
	if err != nil {
		host = serverHint.String()
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return ip, ip.Is6(), nil
	}
	return netip.Addr{}, false, fmt.Errorf("faketcp: cannot determine target IP from %v", serverHint)
}

// discoverRoutedLocalIP asks the kernel routing table (honoring bindInterface and
// fwmark) which local source IP will be used to reach dstIP, without sending any packet.
func discoverRoutedLocalIP(dstIP netip.Addr, isIPv6 bool, ctrl RawSocketControl) (netip.Addr, error) {
	network := "udp4"
	if isIPv6 {
		network = "udp6"
	}
	d := net.Dialer{}
	if ctrl != nil {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			return ctrl(c)
		}
	}
	probeTarget := net.JoinHostPort(dstIP.String(), "443")
	conn, err := d.Dial(network, probeTarget)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("faketcp: failed to discover local source IP towards %s: %w", dstIP, err)
	}
	defer conn.Close()
	uaddr := conn.LocalAddr().(*net.UDPAddr)
	ip, ok := netip.AddrFromSlice(uaddr.IP)
	if !ok {
		return netip.Addr{}, errors.New("faketcp: kernel returned invalid local source IP")
	}
	return ip.Unmap(), nil
}

// enableUDPPktInfoAndDF configures the UDP leg of a DualPacketConn with DF=1 (for
// DPLPMTUD, since DualPacketConn uses basicConn in quic-go) and PKTINFO (so
// camouflage server_id checks and decoy source-IP pinning keep working).
func enableUDPPktInfoAndDF(pc net.PacketConn) {
	sc, ok := pc.(syscall.Conn)
	if !ok {
		return
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
	})
}
