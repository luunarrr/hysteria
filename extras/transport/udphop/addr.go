package udphop

import (
	"fmt"
	"net"

	"github.com/apernet/hysteria/extras/v2/utils"
)

type InvalidPortError struct {
	PortStr string
}

func (e InvalidPortError) Error() string {
	return fmt.Sprintf("%s is not a valid port number or range", e.PortStr)
}

// UDPHopAddr contains an IP address and a normalized union of port ranges.
type UDPHopAddr struct {
	IP      net.IP
	Ranges  utils.PortUnion
	PortStr string
}

func (a *UDPHopAddr) Network() string {
	return "udphop"
}

func (a *UDPHopAddr) String() string {
	return net.JoinHostPort(a.IP.String(), a.PortStr)
}

// PortCount returns the total number of distinct ports covered by Ranges.
func (a *UDPHopAddr) PortCount() int {
	total := 0
	for _, r := range a.Ranges {
		total += int(r.End) - int(r.Start) + 1
	}
	return total
}

// AddrAt maps an index in [0, PortCount()) onto the corresponding UDP address
// without materializing one net.UDPAddr per port in large ranges.
func (a *UDPHopAddr) AddrAt(index int) *net.UDPAddr {
	for _, r := range a.Ranges {
		span := int(r.End) - int(r.Start) + 1
		if index < span {
			return &net.UDPAddr{
				IP:   a.IP,
				Port: int(r.Start) + index,
			}
		}
		index -= span
	}
	return nil
}

func ResolveUDPHopAddr(addr string) (*UDPHopAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip, err := net.ResolveIPAddr("ip", host)
	if err != nil {
		return nil, err
	}
	pu := utils.ParsePortUnion(portStr)
	if pu == nil {
		return nil, InvalidPortError{portStr}
	}
	return &UDPHopAddr{
		IP:      ip.IP,
		Ranges:  pu,
		PortStr: portStr,
	}, nil
}
