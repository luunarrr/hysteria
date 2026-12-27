package faketcp

import (
	"net"
	"net/netip"
	"syscall"
	"time"
)

// RawSocketControl configures low-level socket descriptors (such as SO_BINDTODEVICE
// and SO_MARK) before binding.
type RawSocketControl func(c syscall.RawConn) error

// ClientConfig configures a client-side Fake-TCP PacketConn.
type ClientConfig struct {
	// FakeSNI, when non-empty, performs a synthetic TLS 1.3 handshake carrying
	// this SNI right after the TCP 3-way handshake and frames all datagrams as
	// TLS 1.3 ApplicationData records (0x17 0x03 0x03).
	FakeSNI string
	// PSK authenticates ClientHello.Random[24:32] when FakeSNI is set.
	PSK []byte
	// Control applies optional socket options (bindInterface, fwmark) to both
	// the raw TCP socket and the local port-reservation guard socket.
	Control RawSocketControl
}

// ServerConfig configures a server-side Fake-TCP PacketConn.
type ServerConfig struct {
	// Secrets authenticates incoming Fake-TLS ClientHello packets when non-empty.
	// Plain Fake-TCP clients remain unaffected; scanners sending unauthenticated
	// TLS ClientHello probes are dropped without receiving a fake ServerHello.
	Secrets [][]byte
}

// rawTCPConn abstracts the OS raw TCP socket + local port guard so the full TCP
// and Fake-TLS state machines can be deterministically unit- and QUIC-tested on
// any platform while binding real AF_INET/AF_INET6 SOCK_RAW sockets on Linux.
type rawTCPConn interface {
	ReadSegment(buf []byte) (tcpSeg []byte, srcIP, dstIP netip.Addr, ifIndex int, err error)
	WriteSegment(tcpSeg []byte, srcIP, dstIP netip.Addr, ifIndex int) error
	LocalAddr() *net.UDPAddr
	LocalIP() netip.Addr
	LocalPort() uint16
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
	SetReadBuffer(bytes int) error
	SetWriteBuffer(bytes int) error
	SyscallConn() (syscall.RawConn, error)
	Close() error
}

func addrPortFromNetAddr(addr net.Addr) (netip.AddrPort, bool) {
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		ip, ok := netip.AddrFromSlice(ua.IP)
		if !ok {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port)), true
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

func udpAddrFromAddrPort(ap netip.AddrPort) *net.UDPAddr {
	ip := ap.Addr().Unmap()
	if ip.Is4() {
		a4 := ip.As4()
		return &net.UDPAddr{IP: net.IP(a4[:]), Port: int(ap.Port())}
	}
	a16 := ip.As16()
	return &net.UDPAddr{IP: net.IP(a16[:]), Port: int(ap.Port())}
}
