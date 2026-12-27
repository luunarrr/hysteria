package faketcp

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	TCPHeaderMinLen = 20
	TCPSYNHeaderLen = 32 // 20B base + 12B options (MSS + NOP + WS + NOP + NOP + SACK_PERM)

	FlagFIN uint8 = 0x01
	FlagSYN uint8 = 0x02
	FlagRST uint8 = 0x04
	FlagPSH uint8 = 0x08
	FlagACK uint8 = 0x10

	DefaultWindowSize uint16 = 65535
	DefaultWinScale   uint8  = 8 // 65535 << 8 = ~16 MiB window

	DefaultMSSv4 uint16 = 1460
	DefaultMSSv6 uint16 = 1440

	PlainFrameHeaderLen = 2
	TLSRecordHeaderLen  = 5

	// Extra wire overhead compared to an 8-byte UDP header.
	OverheadPlain = (TCPHeaderMinLen - 8) + PlainFrameHeaderLen // +14 bytes
	OverheadTLS   = (TCPHeaderMinLen - 8) + TLSRecordHeaderLen  // +17 bytes

	MinPayloadSize = 8
	MaxPayloadSize = 16384

	rawReadBufSize = 65535
)

var (
	ErrUnsupported     = errors.New("faketcp transport is only supported on Linux")
	ErrPayloadTooSmall = errors.New("faketcp: datagram smaller than minimum framing size")
	ErrPayloadTooLarge = errors.New("faketcp: datagram exceeds maximum framing size")
)

type tcpHeader struct {
	SrcPort uint16
	DstPort uint16
	Seq     uint32
	Ack     uint32
	Flags   uint8
	Window  uint16
}

// marshalTCP encodes a TCP segment (header + optional 12-byte SYN options + payload)
// into dst and writes the IPv4/IPv6 pseudo-header TCP checksum.
// Callers must ensure len(dst) >= headerLen + len(payload).
func marshalTCP(dst []byte, h tcpHeader, synMSS uint16, payload []byte, srcIP, dstIP netip.Addr) int {
	hdrLen := TCPHeaderMinLen
	if synMSS > 0 {
		hdrLen = TCPSYNHeaderLen
	}
	total := hdrLen + len(payload)

	binary.BigEndian.PutUint16(dst[0:2], h.SrcPort)
	binary.BigEndian.PutUint16(dst[2:4], h.DstPort)
	binary.BigEndian.PutUint32(dst[4:8], h.Seq)
	binary.BigEndian.PutUint32(dst[8:12], h.Ack)
	dst[12] = uint8((hdrLen / 4) << 4)
	dst[13] = h.Flags
	binary.BigEndian.PutUint16(dst[14:16], h.Window)
	dst[16] = 0
	dst[17] = 0
	dst[18] = 0
	dst[19] = 0

	if synMSS > 0 {
		// Windows 10/11 SYN option layout (12 bytes):
		// MSS (4) + NOP (1) + WScale (3) + NOP (1) + NOP (1) + SACK Permitted (2).
		// Deliberately omits TSopt so 20-byte data segments carry no timestamp overhead
		// and never trigger middlebox PAWS drops.
		dst[20] = 2
		dst[21] = 4
		binary.BigEndian.PutUint16(dst[22:24], synMSS)
		dst[24] = 1 // NOP
		dst[25] = 3 // Window Scale
		dst[26] = 3
		dst[27] = DefaultWinScale
		dst[28] = 1 // NOP
		dst[29] = 1 // NOP
		dst[30] = 4 // SACK Permitted
		dst[31] = 2
	}

	if len(payload) > 0 {
		copy(dst[hdrLen:total], payload)
	}

	csum := tcpChecksum(srcIP, dstIP, dst[:total])
	binary.BigEndian.PutUint16(dst[16:18], csum)
	return total
}

func parseTCP(seg []byte) (h tcpHeader, payload []byte, ok bool) {
	if len(seg) < TCPHeaderMinLen {
		return tcpHeader{}, nil, false
	}
	hdrLen := int(seg[12]>>4) * 4
	if hdrLen < TCPHeaderMinLen || hdrLen > len(seg) {
		return tcpHeader{}, nil, false
	}
	h = tcpHeader{
		SrcPort: binary.BigEndian.Uint16(seg[0:2]),
		DstPort: binary.BigEndian.Uint16(seg[2:4]),
		Seq:     binary.BigEndian.Uint32(seg[4:8]),
		Ack:     binary.BigEndian.Uint32(seg[8:12]),
		Flags:   seg[13] & 0x3f,
		Window:  binary.BigEndian.Uint16(seg[14:16]),
	}
	return h, seg[hdrLen:], true
}

func verifyTCPChecksum(srcIP, dstIP netip.Addr, seg []byte) bool {
	if len(seg) < TCPHeaderMinLen || !srcIP.IsValid() || !dstIP.IsValid() {
		return false
	}
	want := binary.BigEndian.Uint16(seg[16:18])
	got := tcpChecksumWithZeroedField(srcIP, dstIP, seg)
	return got == want
}

func tcpChecksum(srcIP, dstIP netip.Addr, seg []byte) uint16 {
	return tcpChecksumWithZeroedField(srcIP, dstIP, seg)
}

func tcpChecksumWithZeroedField(srcIP, dstIP netip.Addr, seg []byte) uint16 {
	var sum uint32
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	if srcIP.Is4() && dstIP.Is4() {
		s4 := srcIP.As4()
		d4 := dstIP.As4()
		sum += uint32(binary.BigEndian.Uint16(s4[0:2]))
		sum += uint32(binary.BigEndian.Uint16(s4[2:4]))
		sum += uint32(binary.BigEndian.Uint16(d4[0:2]))
		sum += uint32(binary.BigEndian.Uint16(d4[2:4]))
		sum += 6 // IPPROTO_TCP
		sum += uint32(len(seg))
	} else {
		s6 := srcIP.As16()
		d6 := dstIP.As16()
		for i := 0; i < 16; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(s6[i : i+2]))
			sum += uint32(binary.BigEndian.Uint16(d6[i : i+2]))
		}
		tcpLen := uint32(len(seg))
		sum += tcpLen >> 16
		sum += tcpLen & 0xffff
		sum += 6 // IPPROTO_TCP
	}

	// Sum segment while treating bytes [16:18] (checksum field) as zero.
	n := len(seg)
	for i := 0; i+1 < n; i += 2 {
		if i == 16 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(seg[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(seg[n-1]) << 8
	}

	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

// seqAfter reports whether sequence number a is strictly after b in modulo-2^32 space.
func seqAfter(a, b uint32) bool {
	return int32(a-b) > 0
}

// seqInSendWindow checks whether an incoming RST's sequence number plausibly belongs
// to our active send window around sndNxt, rejecting blind off-path RST guesses.
func seqInSendWindow(seq, sndNxt uint32) bool {
	const (
		backWindow = 256 * 1024
		fwdWindow  = 4 * 1024
	)
	return int32(seq-(sndNxt-backWindow)) >= 0 && int32((sndNxt+fwdWindow)-seq) >= 0
}

// plainLenMask derives a 16-bit mask from the first 8 high-entropy bytes of a QUIC
// (or Salamander/Gecko) datagram so the 2-byte length header has no static 0x05xx
// prefix on the wire and never depends on NAT-mutable IP/TCP header fields.
func plainLenMask(payloadFirst8 []byte) uint16 {
	v0 := binary.BigEndian.Uint32(payloadFirst8[0:4])
	v1 := binary.BigEndian.Uint32(payloadFirst8[4:8])
	h := v0 ^ (v1 * 0x9e3779b1)
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	return uint16(h)
}

// framePlain encodes [maskedLen:2][payload] into dst and returns 2 + len(payload).
func framePlain(dst, payload []byte) (int, error) {
	if len(payload) < MinPayloadSize {
		return 0, ErrPayloadTooSmall
	}
	if len(payload) > MaxPayloadSize {
		return 0, ErrPayloadTooLarge
	}
	mask := plainLenMask(payload[:8])
	binary.BigEndian.PutUint16(dst[0:2], uint16(len(payload))^mask)
	copy(dst[2:], payload)
	return 2 + len(payload), nil
}

// unframePlain pops one or more plain-framed datagrams from buf (supporting both
// normal single-datagram TCP segments and NIC GRO / hypervisor RSC coalesced segments).
// Returns false if the first frame is invalid, allowing the server to reject non-FakeTCP
// probes cleanly.
func unframePlain(buf []byte, emit func(pkt []byte)) bool {
	if len(buf) < PlainFrameHeaderLen+MinPayloadSize {
		return false
	}
	parsedAny := false
	for len(buf) >= PlainFrameHeaderLen+MinPayloadSize {
		mask := plainLenMask(buf[2:10])
		pktLen := int(binary.BigEndian.Uint16(buf[0:2]) ^ mask)
		if pktLen < MinPayloadSize || pktLen > MaxPayloadSize || PlainFrameHeaderLen+pktLen > len(buf) {
			return parsedAny
		}
		emit(buf[2 : 2+pktLen])
		buf = buf[2+pktLen:]
		parsedAny = true
	}
	return parsedAny
}
