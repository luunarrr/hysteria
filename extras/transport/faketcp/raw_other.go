//go:build !linux

package faketcp

import "net"

func openClientRawConn(_ net.Addr, _ RawSocketControl) (rawTCPConn, error) {
	return nil, ErrUnsupported
}

func openServerRawConn(_ *net.UDPAddr) (rawTCPConn, error) {
	return nil, ErrUnsupported
}

func enableUDPPktInfoAndDF(_ net.PacketConn) {}
