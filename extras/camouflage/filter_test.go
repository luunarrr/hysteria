package camouflage

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
	quic "github.com/apernet/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/ipv4"
)

func TestSourceIP(t *testing.T) {
	assert.Equal(t, "203.0.113.9", sourceIP(&net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 4433}))
	assert.Equal(t, "2001:db8::1", sourceIP(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 4433}))
	assert.Equal(t, "203.0.113.9", sourceIP(&net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 443}))
}

func newTestFilter(config FilterConfig) *Filter {
	if config.TimeBucketSize <= 0 {
		config.TimeBucketSize = DefaultTimeBucket
	}
	if config.IdleTimeout <= 0 {
		config.IdleTimeout = 30 * time.Second
	}
	return &Filter{
		conn:      nil, // processPacket never touches the conn; relay is nil-guarded
		config:    config,
		replayMap: make(map[[DCIDLen]byte]string),
		authSet:   make(map[string]time.Time),
		cidSet:    make(map[[DCIDLen]byte]time.Time),
		done:      make(chan struct{}),
	}
}

// issueConnectionID has the filter issue a connection ID as it does for the
// server's transport after ConfigureServer.
func issueConnectionID(t *testing.T, f *Filter) quic.ConnectionID {
	t.Helper()
	tr := &quic.Transport{}
	f.ConfigureServer(tr, &quic.Config{})
	id, err := tr.ConnectionIDGenerator.GenerateConnectionID()
	require.NoError(t, err)
	return id
}

// knowsConnectionID says if id is one of the connection IDs that the server
// issued and that the filter has not forgotten.
func (f *Filter) knowsConnectionID(id quic.ConnectionID) bool {
	var cid [DCIDLen]byte
	copy(cid[:], id.Bytes())
	f.authMu.Lock()
	defer f.authMu.Unlock()
	_, ok := f.cidSet[cid]
	return ok
}

// initialPacket is a QUIC Initial carrying the given 8-byte DCID.
func initialPacket(dcid []byte) []byte {
	p := []byte{0xC0, 0x00, 0x00, 0x00, 0x01, byte(len(dcid))}
	p = append(p, dcid...)
	return append(p, 0x00)
}

// TestProcessPacket_RateLimitCountsPerIP pins the failure counter to the source
// IP. A scanner varying its source port must not get a fresh counter per
// packet, which is what keying on the full 4-tuple would have given it.
func TestProcessPacket_RateLimitCountsPerIP(t *testing.T) {
	rl := NewRateLimiter(3, time.Minute)
	f := newTestFilter(FilterConfig{
		Secrets:     map[string][]byte{"fleet": []byte("the-real-secret")},
		RateLimiter: rl,
	})

	packet := initialPacket([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	for port := 1000; port < 1003; port++ {
		src := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: port}
		assert.False(t, f.processPacket(packet, src, nil), "unauthenticated packet must not reach quic-go")
	}

	assert.True(t, rl.IsRateLimited("203.0.113.9"), "three failures from one IP should trip a threshold of 3")
	assert.False(t, rl.IsRateLimited("203.0.113.10"), "an unrelated source must be unaffected")
}

func TestProcessPacket_ValidDCIDAccepted(t *testing.T) {
	psk := DerivePSK("alice:hunter2")
	serverIP := net.ParseIP("203.0.113.7")
	f := newTestFilter(FilterConfig{
		Secrets:     map[string][]byte{"alice": psk},
		ServerIPs:   []net.IP{serverIP},
		RateLimiter: NewRateLimiter(3, time.Minute),
	})

	dcid, err := GenerateDCID(psk, serverIP, 0)
	assert.NoError(t, err)

	src := &net.UDPAddr{IP: net.ParseIP("198.51.100.4"), Port: 5000}
	assert.True(t, f.processPacket(initialPacket(dcid), src, nil))

	// The source is now authenticated, so its short-header packets pass too.
	assert.True(t, f.processPacket([]byte{0x40, 0xAA, 0xBB}, src, nil))
	// A different source is not.
	other := &net.UDPAddr{IP: net.ParseIP("198.51.100.5"), Port: 5000}
	assert.False(t, f.processPacket([]byte{0x40, 0xAA, 0xBB}, other, nil))
}

// quicVersion2 is the version field of QUIC version 2, which quic-go accepts
// beside version 1 and in which the long-header type bits have other meanings.
const quicVersion2 uint32 = 0x6b3343cf

// longHeaderPacket is a QUIC long-header packet with the given first byte and
// version, for the given connection ID.
func longHeaderPacket(first byte, version uint32, dcid []byte) []byte {
	p := []byte{first, byte(version >> 24), byte(version >> 16), byte(version >> 8), byte(version), byte(len(dcid))}
	return append(p, dcid...)
}

// handshakePacket is a QUIC version 1 Handshake packet for the given connection
// ID: a long header that is not an Initial.
func handshakePacket(dcid []byte) []byte {
	return longHeaderPacket(0xE0, quicVersion1, dcid)
}

// TestProcessPacket_AuthenticationFollowsTheIPAcrossPorts is the port hopping
// case. A client that hops opens a new socket for each hop, so the packets of
// one connection arrive from one address and a series of ports. Each of them
// must pass and none may count as a failure, or the first hop ends the
// connection and the packets that follow it shut the address out. The packets
// here carry no connection ID that the filter knows, so that only the address
// speaks for them.
func TestProcessPacket_AuthenticationFollowsTheIPAcrossPorts(t *testing.T) {
	psk := DerivePSK("alice:hunter2")
	serverIP := net.ParseIP("203.0.113.7")
	rl := NewRateLimiter(1, time.Minute)
	var relayed []string
	f := newTestFilter(FilterConfig{
		Secrets:     map[string][]byte{"alice": psk},
		ServerIPs:   []net.IP{serverIP},
		RateLimiter: rl,
		RelayFunc:   func(_ net.Addr, reason string) { relayed = append(relayed, reason) },
	})
	dcid, err := GenerateDCID(psk, serverIP, 0)
	require.NoError(t, err)

	clientIP := net.ParseIP("198.51.100.4")
	require.True(t, f.processPacket(initialPacket(dcid), &net.UDPAddr{IP: clientIP, Port: 5000}, nil))

	for port := 5001; port < 5004; port++ {
		hopped := &net.UDPAddr{IP: clientIP, Port: port}
		assert.True(t, f.processPacket([]byte{0x40, 0xAA, 0xBB}, hopped, nil), "short header from port %d", port)
		assert.True(t, f.processPacket(handshakePacket([]byte{1, 2, 3, 4}), hopped, nil), "long header from port %d", port)
	}
	assert.Empty(t, relayed)
	assert.False(t, rl.IsRateLimited(clientIP.String()), "a threshold of 1 shows that no hop counted as a failure")

	neighbour := &net.UDPAddr{IP: net.ParseIP("198.51.100.5"), Port: 5001}
	assert.False(t, f.processPacket([]byte{0x40, 0xAA, 0xBB}, neighbour, nil), "another address stays unauthenticated")
}

// TestProcessPacket_AnAuthenticatedAddressCannotOpenAConnection pins the limit
// of what an authenticated address is trusted with. Its non-Initial packets
// pass on the strength of the address. A new connection does not, from any of
// its ports and in any QUIC version.
//
// The version 2 cases are the ones that an address rule opens if nothing reads
// the version. A version 2 Initial carries the type bits of a version 1 0-RTT
// packet, so a filter that reads the type alone takes it for a packet that
// needs no token, and quic-go, which accepts version 2, opens a connection for
// it. Every host that shares an address with a client could then reach the
// real server without a credential.
func TestProcessPacket_AnAuthenticatedAddressCannotOpenAConnection(t *testing.T) {
	psk := DerivePSK("alice:hunter2")
	serverIP := net.ParseIP("203.0.113.7")
	var relayed []string
	f := newTestFilter(FilterConfig{
		Secrets:   map[string][]byte{"alice": psk},
		ServerIPs: []net.IP{serverIP},
		RelayFunc: func(_ net.Addr, reason string) { relayed = append(relayed, reason) },
	})
	dcid, err := GenerateDCID(psk, serverIP, 0)
	require.NoError(t, err)

	clientIP := net.ParseIP("198.51.100.4")
	first := &net.UDPAddr{IP: clientIP, Port: 5000}
	other := &net.UDPAddr{IP: clientIP, Port: 5001}
	require.True(t, f.processPacket(initialPacket(dcid), first, nil))

	tokenless := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	assert.False(t, f.processPacket(initialPacket(tokenless), first, nil), "version 1 Initial, the port that authenticated")
	assert.False(t, f.processPacket(initialPacket(tokenless), other, nil), "version 1 Initial, another port")
	assert.False(t, f.processPacket(longHeaderPacket(0xD0, quicVersion2, tokenless), first, nil), "version 2 Initial, the port that authenticated")
	assert.False(t, f.processPacket(longHeaderPacket(0xD0, quicVersion2, tokenless), other, nil), "version 2 Initial, another port")
	assert.False(t, f.processPacket(longHeaderPacket(0xF0, quicVersion2, tokenless), other, nil), "version 2 Handshake")
	assert.False(t, f.processPacket(longHeaderPacket(0xE0, 0x0a0a0a0a, tokenless), other, nil), "a version that nothing speaks")
	assert.False(t, f.processPacket(longHeaderPacket(0xE0, 0, tokenless), other, nil), "version 0, the mark of a Version Negotiation packet")
	assert.False(t, f.processPacket(longHeaderPacket(0xC0, quicVersion2, dcid), other, nil), "a valid token under a version 2 header")
	assert.Equal(t, []string{
		"no configured secret matches the token",
		"no configured secret matches the token",
		"long header of a QUIC version other than 1",
		"long header of a QUIC version other than 1",
		"long header of a QUIC version other than 1",
		"long header of a QUIC version other than 1",
		"long header of a QUIC version other than 1",
		"long header of a QUIC version other than 1",
	}, relayed)

	assert.True(t, f.processPacket(handshakePacket([]byte{1, 2, 3, 4}), other, nil), "a version 1 Handshake packet still passes")
}

// TestProcessPacket_AnotherQUICVersionCountsAsAFailure checks that a long
// header of a version no client sends is counted as a failure, from an address
// that is authenticated and from one that is not.
func TestProcessPacket_AnotherQUICVersionCountsAsAFailure(t *testing.T) {
	psk := DerivePSK("alice:hunter2")
	serverIP := net.ParseIP("203.0.113.7")
	rl := NewRateLimiter(1, time.Minute)
	f := newTestFilter(FilterConfig{
		Secrets:     map[string][]byte{"alice": psk},
		ServerIPs:   []net.IP{serverIP},
		RateLimiter: rl,
	})
	dcid, err := GenerateDCID(psk, serverIP, 0)
	require.NoError(t, err)

	clientIP := net.ParseIP("198.51.100.4")
	require.True(t, f.processPacket(initialPacket(dcid), &net.UDPAddr{IP: clientIP, Port: 5000}, nil))
	require.False(t, rl.IsRateLimited(clientIP.String()))

	version2 := longHeaderPacket(0xD0, quicVersion2, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	assert.False(t, f.processPacket(version2, &net.UDPAddr{IP: clientIP, Port: 5001}, nil))
	assert.True(t, rl.IsRateLimited(clientIP.String()), "one failure reaches a threshold of 1")

	stranger := net.ParseIP("198.51.100.5")
	assert.False(t, f.processPacket(version2, &net.UDPAddr{IP: stranger, Port: 5001}, nil))
	assert.True(t, rl.IsRateLimited(stranger.String()), "an address that never authenticated is counted too")
}

// TestProcessPacket_ATokenStaysWithTheSocketThatShowedIt keeps the address rule
// away from the token. The address authenticates a client's later packets, but
// its token crosses the network in clear, so the same token from another port
// of that address is a replay like one from anywhere else: it goes to the
// decoy, with an alert. Only the socket that showed the token first may show it
// again, which is what a retransmitted first packet is.
func TestProcessPacket_ATokenStaysWithTheSocketThatShowedIt(t *testing.T) {
	psk := DerivePSK("alice:hunter2")
	serverIP := net.ParseIP("203.0.113.7")
	var alerts, relayed []string
	f := newTestFilter(FilterConfig{
		Secrets:   map[string][]byte{"alice": psk},
		ServerIPs: []net.IP{serverIP},
		AlertFunc: func(_ net.Addr, reason, label string) { alerts = append(alerts, label+": "+reason) },
		RelayFunc: func(_ net.Addr, reason string) { relayed = append(relayed, reason) },
	})
	dcid, err := GenerateDCID(psk, serverIP, 0)
	require.NoError(t, err)
	first := initialPacket(dcid)

	clientIP := net.ParseIP("198.51.100.4")
	socket := &net.UDPAddr{IP: clientIP, Port: 5000}
	require.True(t, f.processPacket(first, socket, nil))
	assert.True(t, f.processPacket(first, socket, nil), "the first packet sent again from its own socket")
	assert.Empty(t, alerts)
	assert.Empty(t, relayed)

	assert.False(t, f.processPacket(first, &net.UDPAddr{IP: clientIP, Port: 5001}, nil), "the same token from another port of the address")
	elsewhere := &net.UDPAddr{IP: net.ParseIP("198.51.100.5"), Port: 5000}
	assert.False(t, f.processPacket(first, elsewhere, nil), "the same token from another address")
	assert.Equal(t, []string{
		"alice: DCID replay from different source",
		"alice: DCID replay from different source",
	}, alerts)
	assert.Equal(t, []string{
		"token already used by a different source",
		"token already used by a different source",
	}, relayed)
	assert.False(t, f.processPacket([]byte{0x40, 0xAA, 0xBB}, elsewhere, nil), "a replay must not authenticate its address")
}

// TestProcessPacket_AKnownConnectionIDAuthenticatesANewAddress is the case of a
// client whose address changes in the middle of a connection. A packet that
// carries a connection ID this server issued passes from an address the filter
// does not know, and authenticates that address, so that the packets after it
// pass also when the connection has moved to an ID the filter has forgotten.
// The new address is trusted with no more than the first one was: it cannot
// open a connection, in any QUIC version.
func TestProcessPacket_AKnownConnectionIDAuthenticatesANewAddress(t *testing.T) {
	var relayed []string
	f := newTestFilter(FilterConfig{
		Secrets:   map[string][]byte{"alice": DerivePSK("alice:hunter2")},
		RelayFunc: func(_ net.Addr, reason string) { relayed = append(relayed, reason) },
	})
	issued := issueConnectionID(t, f)

	moved := net.ParseIP("198.51.100.9")
	unknownID := []byte{0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	require.False(t, f.processPacket(unknownID, &net.UDPAddr{IP: moved, Port: 6000}, nil), "the address is not known yet")

	withIssuedID := append([]byte{0x40}, issued.Bytes()...)
	assert.True(t, f.processPacket(withIssuedID, &net.UDPAddr{IP: moved, Port: 6000}, nil), "an issued connection ID from a new address")
	assert.True(t, f.processPacket(unknownID, &net.UDPAddr{IP: moved, Port: 6001}, nil), "the address is authenticated now, on all its ports")

	tokenless := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	other := &net.UDPAddr{IP: moved, Port: 6001}
	assert.False(t, f.processPacket(initialPacket(tokenless), other, nil), "version 1 Initial with no token")
	assert.False(t, f.processPacket(longHeaderPacket(0xD0, quicVersion2, tokenless), other, nil), "version 2 Initial")
	assert.False(t, f.processPacket(longHeaderPacket(0xD0, quicVersion2, issued.Bytes()), other, nil), "version 2 Initial under an issued connection ID")
	assert.Equal(t, []string{
		"short header from an unauthenticated source",
		"no configured secret matches the token",
		"long header of a QUIC version other than 1",
		"long header of a QUIC version other than 1",
	}, relayed)
}

// TestProcessPacket_AnInitialPassesOnAnIssuedConnectionID is the packet that a
// client sends after it has heard from the server: an Initial that carries the
// server's connection ID where the first one carried the token. It must pass,
// and count as no failure, or a client that lost a part of its first flight
// cannot send that part again. The filter lets it pass from each address,
// because quic-go decides what such an Initial may do, but the address gets
// nothing from it: it is not authenticated. The version rule comes first,
// because the type bits of an Initial mean another packet type in another QUIC
// version. And the ID has its normal lifetime.
func TestProcessPacket_AnInitialPassesOnAnIssuedConnectionID(t *testing.T) {
	psk := DerivePSK("alice:hunter2")
	rl := NewRateLimiter(3, time.Minute)
	var relayed []string
	f := newTestFilter(FilterConfig{
		Secrets:     map[string][]byte{"alice": psk},
		RateLimiter: rl,
		RelayFunc:   func(_ net.Addr, reason string) { relayed = append(relayed, reason) },
	})

	client := &net.UDPAddr{IP: net.ParseIP("198.51.100.4"), Port: 5000}
	stranger := &net.UDPAddr{IP: net.ParseIP("198.51.100.5"), Port: 5000}
	token, err := GenerateDCID(psk, net.ParseIP("203.0.113.7"), 0)
	require.NoError(t, err)
	require.True(t, f.processPacket(initialPacket(token), client, nil))
	issued := issueConnectionID(t, f)
	underIssuedID := initialPacket(issued.Bytes())
	for range 5 {
		require.True(t, f.processPacket(underIssuedID, client, nil), "Initial under an issued connection ID")
	}
	assert.False(t, rl.IsRateLimited("198.51.100.4"), "such an Initial is no failure")
	assert.True(t, f.processPacket(underIssuedID, stranger, nil), "the filter leaves such an Initial to quic-go")
	assert.False(t, f.processPacket([]byte{0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9}, stranger, nil), "an Initial under an issued connection ID authenticates no address")

	assert.False(t, f.processPacket(longHeaderPacket(0xC0, quicVersion2, issued.Bytes()), client, nil), "the type bits of an Initial in QUIC version 2")
	assert.False(t, f.processPacket(longHeaderPacket(0xC0, 0x0a0a0a0a, issued.Bytes()), client, nil), "the type bits of an Initial in an unknown version")

	var cid [DCIDLen]byte
	copy(cid[:], issued.Bytes())
	f.authMu.Lock()
	f.cidSet[cid] = time.Now().Add(-f.config.IdleTimeout)
	f.authMu.Unlock()
	assert.False(t, f.processPacket(underIssuedID, client, nil), "no packet has carried the ID for IdleTimeout")

	assert.Equal(t, []string{
		"short header from an unauthenticated source",
		"long header of a QUIC version other than 1",
		"long header of a QUIC version other than 1",
		"no configured secret matches the token",
	}, relayed)
}

// TestAcceptInitial_OnlyATokenOpensAConnection covers what ConfigureServer
// sets on the server, and the answer that the filter gives quic-go before an
// Initial opens a connection. Each token that processPacket can accept must
// get a yes: one of each secret, one of the previous time bucket, and one that
// names an address the server has not configured, because the address checks
// are not made here. Each other ID must get a no. An ID that the filter issued
// is forgotten on that no, because quic-go asks only when no connection holds
// the ID.
func TestAcceptInitial_OnlyATokenOpensAConnection(t *testing.T) {
	alice := DerivePSK("alice:hunter2")
	bob := DerivePSK("bob:hunter2")
	serverIP := net.ParseIP("203.0.113.7")
	var relayed []string
	f := newTestFilter(FilterConfig{
		Secrets:   map[string][]byte{"alice": alice, "bob": bob},
		ServerIPs: []net.IP{serverIP},
		RelayFunc: func(_ net.Addr, reason string) { relayed = append(relayed, reason) },
	})
	tr := &quic.Transport{}
	config := &quic.Config{}
	f.ConfigureServer(tr, config)
	require.NotNil(t, tr.ConnectionIDGenerator)
	require.NotNil(t, tr.AcceptInitial)
	require.True(t, config.PinHandshakeAddress)

	for _, psk := range [][]byte{alice, bob} {
		for _, mintedAgainst := range []string{"203.0.113.7", "192.0.2.1"} {
			token, err := GenerateDCID(psk, net.ParseIP(mintedAgainst), 0)
			require.NoError(t, err)
			assert.True(t, tr.AcceptInitial(quic.ConnectionIDFromBytes(token)), "token minted against %s", mintedAgainst)
		}
	}
	nonce := []byte{1, 2, 3}
	serverID := ComputeServerID(alice, serverIP)
	tag := computeHMACTag(alice, nonce, currentTimeBucket(DefaultTimeBucket)-1, serverID)
	previous := append(append(nonce, serverID), tag[:hmacTagLen]...)
	assert.True(t, tr.AcceptInitial(quic.ConnectionIDFromBytes(previous)), "token of the previous time bucket")

	unknown, err := GenerateDCID(DerivePSK("carol:hunter2"), serverIP, 0)
	require.NoError(t, err)
	assert.False(t, tr.AcceptInitial(quic.ConnectionIDFromBytes(unknown)), "token of a secret that the server does not have")
	assert.False(t, tr.AcceptInitial(quic.ConnectionID{}), "empty connection ID")
	assert.False(t, tr.AcceptInitial(quic.ConnectionIDFromBytes(make([]byte, 20))), "connection ID of another length")

	client := &net.UDPAddr{IP: net.ParseIP("198.51.100.4"), Port: 5000}
	token, err := GenerateDCID(alice, serverIP, 0)
	require.NoError(t, err)
	require.True(t, f.processPacket(initialPacket(token), client, nil))
	issued, err := tr.ConnectionIDGenerator.GenerateConnectionID()
	require.NoError(t, err)
	require.True(t, f.processPacket(initialPacket(issued.Bytes()), client, nil), "the filter knows the ID")
	assert.False(t, tr.AcceptInitial(issued), "an issued connection ID is not a token")
	assert.False(t, f.processPacket(initialPacket(issued.Bytes()), client, nil), "the filter must have forgotten the ID")
	assert.Equal(t, []string{"no configured secret matches the token"}, relayed)
}

// TestProcessPacket_RelayFuncReports covers the hook that makes a rejection
// visible at all: without it, a client the filter disagrees with and a passing
// scanner look identical from the server, which is silence.
func TestProcessPacket_RelayFuncReports(t *testing.T) {
	var got []string
	psk := DerivePSK("alice:hunter2")
	serverIP := net.ParseIP("203.0.113.7")
	f := newTestFilter(FilterConfig{
		Secrets:   map[string][]byte{"alice": psk},
		ServerIPs: []net.IP{serverIP},
		RelayFunc: func(_ net.Addr, reason string) { got = append(got, reason) },
	})
	src := &net.UDPAddr{IP: net.ParseIP("198.51.100.4"), Port: 5000}

	// A token for a different concentrator: the case that reads as an
	// unreachable server unless something says otherwise.
	elsewhere, err := GenerateDCID(psk, net.ParseIP("192.0.2.1"), 0)
	assert.NoError(t, err)
	assert.False(t, f.processPacket(initialPacket(elsewhere), src, nil))

	assert.False(t, f.processPacket(initialPacket([]byte{1, 2, 3, 4, 5, 6, 7, 8}), src, nil))
	assert.False(t, f.processPacket([]byte{0x40, 0xAA}, src, nil))
	assert.False(t, f.processPacket([]byte{}, src, nil))

	assert.Equal(t, []string{
		"token minted against a different address",
		"no configured secret matches the token",
		"short header from an unauthenticated source",
		"unparseable QUIC header",
	}, got)

	// An accepted packet must not be reported as relayed.
	got = nil
	ok, err := GenerateDCID(psk, serverIP, 0)
	assert.NoError(t, err)
	assert.True(t, f.processPacket(initialPacket(ok), src, nil))
	assert.Empty(t, got)
}

// quic-go chooses between its out-of-band path and basicConn once, at listener
// setup, purely by type-asserting the net.PacketConn it was handed. Failing that
// assertion is silent -- it logs at info on quic-go's own logger, not the
// server's -- and costs IP_PKTINFO, and with it the ability to answer from the
// address a datagram arrived on. A concentrator holding two addresses then
// answers every client from one of them.
//
// Asserted against quic-go's own interface rather than a local copy of the
// method set, so that a change on either side is a build failure here instead of
// a server that quietly replies from the wrong IP.
var _ quic.OOBCapablePacketConn = (*filterUDP)(nil)

func TestWrapPacketConn_KeepsOOBCapabilityOverAUDPSocket(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)

	wrapped := WrapPacketConn(conn, FilterConfig{Secrets: map[string][]byte{"alice": DerivePSK("alice:hunter2")}})
	defer wrapped.Close()

	_, ok := wrapped.(quic.OOBCapablePacketConn)
	assert.True(t, ok, "a wrapped UDP socket must still look OOB-capable to quic-go")
}

// A conn that is not a UDP socket has no OOB to preserve, and claiming
// otherwise would send quic-go down a path whose methods cannot work.
func TestWrapPacketConn_PlainPacketConnStaysPlain(t *testing.T) {
	wrapped := WrapPacketConn(nonUDPConn{}, FilterConfig{})
	defer wrapped.Close()

	_, ok := wrapped.(quic.OOBCapablePacketConn)
	assert.False(t, ok, "only a real UDP socket can honour the OOB interface")
}

type nonUDPConn struct{ net.PacketConn }

func (nonUDPConn) Close() error { return nil }

// The security half of the same change. Once quic-go takes the OOB path it
// never calls ReadFrom again, so a ReadMsgUDP that merely forwards to the socket
// would hand every probe straight to the QUIC stack while the filter sat in the
// call chain looking installed.
func TestFilterUDP_ReadMsgUDPAppliesTheFilter(t *testing.T) {
	psk := DerivePSK("alice:hunter2")

	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	wrapped := WrapPacketConn(srv, FilterConfig{Secrets: map[string][]byte{"alice": psk}})
	defer wrapped.Close()

	oobConn, ok := wrapped.(quic.OOBCapablePacketConn)
	require.True(t, ok)

	cli, err := net.DialUDP("udp", nil, srv.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer cli.Close()

	// A probe first, then a real client. Only the second may ever surface.
	_, err = cli.Write(initialPacket([]byte{1, 2, 3, 4, 5, 6, 7, 8}))
	require.NoError(t, err)
	dcid, err := GenerateDCID(psk, net.ParseIP("203.0.113.7"), 0)
	require.NoError(t, err)
	_, err = cli.Write(initialPacket(dcid))
	require.NoError(t, err)

	require.NoError(t, srv.SetReadDeadline(time.Now().Add(5*time.Second)))
	b := make([]byte, 1500)
	oob := make([]byte, 1024)
	n, _, _, _, err := oobConn.ReadMsgUDP(b, oob)
	require.NoError(t, err)
	assert.Equal(t, initialPacket(dcid), b[:n],
		"the probe must be swallowed; only the authenticated packet reaches quic-go")
}

// The decoy answers a probe on the same socket the probe hit, so on a server
// holding two addresses it must answer from the one that was dialled. Getting
// that wrong is not a broken relay so much as a broken disguise: an observer
// comparing both addresses sees a reply arrive from one it never contacted,
// which no ordinary web server does.
func TestReplySourceOOB(t *testing.T) {
	assert.Nil(t, replySourceOOB(nil), "no control message, nothing to pin")
	assert.Nil(t, replySourceOOB([]byte{}), "empty control message")
	// Not a cmsg. Must be refused rather than passed to the kernel or panicked on.
	assert.Nil(t, replySourceOOB([]byte{0xde, 0xad, 0xbe, 0xef}))
}

// oobRecorder stands in for the raw socket so the relay's choice of write path
// is observable without a multi-homed host to test on.
type oobRecorder struct {
	net.PacketConn
	msgOOB  []byte
	msgAddr *net.UDPAddr
	plain   int
}

func (o *oobRecorder) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	o.msgOOB = append([]byte(nil), oob...)
	o.msgAddr = addr
	return len(b), len(oob), nil
}

func (o *oobRecorder) WriteTo(b []byte, _ net.Addr) (int, error) {
	o.plain++
	return len(b), nil
}

func TestUDPRelay_WriteBackPrefersThePinnedSource(t *testing.T) {
	rec := &oobRecorder{}
	r := &UDPRelay{conn: rec, oobConn: rec}
	src := &net.UDPAddr{IP: net.ParseIP("198.51.100.4"), Port: 5000}

	// With a control message, the answer goes back pinned to it.
	r.writeBack([]byte("hi"), src, []byte{1, 2, 3, 4})
	assert.Equal(t, []byte{1, 2, 3, 4}, rec.msgOOB)
	assert.Equal(t, src, rec.msgAddr)
	assert.Zero(t, rec.plain)

	// Without one there is nothing to pin, and an ordinary write is correct
	// rather than a silent drop.
	r.writeBack([]byte("hi"), src, nil)
	assert.Equal(t, 1, rec.plain)
}

// A socket that cannot carry control messages must still relay.
func TestUDPRelay_WriteBackFallsBackWithoutAnOOBSocket(t *testing.T) {
	rec := &oobRecorder{}
	r := &UDPRelay{conn: rec} // oobConn deliberately nil
	r.writeBack([]byte("hi"), &net.UDPAddr{IP: net.ParseIP("198.51.100.4"), Port: 5000}, []byte{1, 2, 3, 4})
	assert.Equal(t, 1, rec.plain)
	assert.Nil(t, rec.msgOOB)
}

// The guard for the crash this shape caused once. quic-go's newConn hands any
// OOB-capable conn that is NOT a batchConn to ipv4.NewPacketConn, which asserts
// its argument to net.Conn without checking and panics on a plain
// net.PacketConn -- and had it not panicked it would have read through the raw
// descriptor, leaving camouflage installed but never consulted.
//
// Satisfying batchConn is what keeps quic-go from going there at all.
var _ interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
} = (*filterUDP)(nil)

func TestFilterUDP_ReadBatchAppliesTheFilter(t *testing.T) {
	psk := DerivePSK("alice:hunter2")

	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	wrapped := WrapPacketConn(srv, FilterConfig{Secrets: map[string][]byte{"alice": psk}})
	defer wrapped.Close()

	batch, ok := wrapped.(interface {
		ReadBatch(ms []ipv4.Message, flags int) (int, error)
	})
	require.True(t, ok, "must satisfy quic-go's batchConn or quic-go reads past the filter")

	cli, err := net.DialUDP("udp", nil, srv.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer cli.Close()

	_, err = cli.Write(initialPacket([]byte{1, 2, 3, 4, 5, 6, 7, 8})) // probe
	require.NoError(t, err)
	dcid, err := GenerateDCID(psk, net.ParseIP("203.0.113.7"), 0)
	require.NoError(t, err)
	_, err = cli.Write(initialPacket(dcid)) // real client
	require.NoError(t, err)

	require.NoError(t, srv.SetReadDeadline(time.Now().Add(5*time.Second)))
	ms := []ipv4.Message{{Buffers: [][]byte{make([]byte, 1500)}, OOB: make([]byte, 1024)}}
	n, err := batch.ReadBatch(ms, 0)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	assert.Equal(t, initialPacket(dcid), ms[0].Buffers[0][:ms[0].N],
		"the probe must be swallowed on the batch path too")
	assert.NotNil(t, ms[0].Addr, "quic-go reads Addr straight off the message")
}

// rebindingConn is a client socket that can be replaced by a new one, on a new
// port, in the middle of a connection. That is what the server sees at each hop
// of a port hopping client, and when a NAT moves a connection to a new port of
// the same address.
type rebindingConn struct {
	mu      sync.Mutex
	socket  *net.UDPConn
	rebinds int
}

func newRebindingConn(t *testing.T) *rebindingConn {
	t.Helper()
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	return &rebindingConn{socket: socket}
}

func (c *rebindingConn) current() (*net.UDPConn, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.socket, c.rebinds
}

// rebind moves the connection to a new socket and closes the old one, which
// also ends a read that waits on it.
func (c *rebindingConn) rebind(t *testing.T) {
	t.Helper()
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	c.mu.Lock()
	old := c.socket
	c.socket = socket
	c.rebinds++
	c.mu.Unlock()
	require.NoError(t, old.Close())
}

// ReadFrom reads from the current socket. An error from a socket that rebind
// has replaced in the meantime is that socket closing, so the read moves to the
// new one.
func (c *rebindingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		socket, rebinds := c.current()
		n, addr, err := socket.ReadFrom(p)
		if _, now := c.current(); err != nil && now != rebinds {
			continue
		}
		return n, addr, err
	}
}

// WriteTo holds the lock for the whole write, so that rebind cannot close the
// socket under it: quic-go ends a connection whose write fails.
func (c *rebindingConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.socket.WriteTo(p, addr)
}

func (c *rebindingConn) Close() error {
	socket, _ := c.current()
	return socket.Close()
}

func (c *rebindingConn) LocalAddr() net.Addr {
	socket, _ := c.current()
	return socket.LocalAddr()
}

func (c *rebindingConn) SetDeadline(t time.Time) error {
	socket, _ := c.current()
	return socket.SetDeadline(t)
}

func (c *rebindingConn) SetReadDeadline(t time.Time) error {
	socket, _ := c.current()
	return socket.SetReadDeadline(t)
}

func (c *rebindingConn) SetWriteDeadline(t time.Time) error {
	socket, _ := c.current()
	return socket.SetWriteDeadline(t)
}

// relayLog collects the reasons the filter gave for the packets it kept from
// quic-go. The filter reports them from quic-go's read loop, so the test reads
// them under a lock.
type relayLog struct {
	mu      sync.Mutex
	reasons []string
}

func (l *relayLog) record(_ net.Addr, reason string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reasons = append(l.reasons, reason)
}

func (l *relayLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.reasons...)
}

// forgetConnectionIDs empties the set of connection IDs that the server issued,
// which is what IdleTimeout does to each ID that no packet has carried for that
// long.
func (f *Filter) forgetConnectionIDs() {
	f.authMu.Lock()
	defer f.authMu.Unlock()
	clear(f.cidSet)
}

// filteredEchoServer starts a QUIC server behind the filter, set up as the
// Hysteria server sets it up: the path manager is off, and the filter
// configures the server. The server accepts connections and the first stream of
// each until ctx ends, and echoes each stream until its connection closes.
func filteredEchoServer(ctx context.Context, t *testing.T, relayed *relayLog) (*Filter, net.Addr) {
	t.Helper()
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	wrapped := WrapPacketConn(socket, FilterConfig{
		Secrets:   map[string][]byte{"alice": DerivePSK("alice:hunter2")},
		RelayFunc: relayed.record,
	})
	t.Cleanup(func() { _ = wrapped.Close() })
	udp, ok := wrapped.(*filterUDP)
	require.True(t, ok)
	tr := &quic.Transport{Conn: wrapped}
	config := &quic.Config{DisablePathManager: true}
	udp.Filter.ConfigureServer(tr, config)
	t.Cleanup(func() { _ = tr.Close() })
	ln, err := tr.Listen(testTLSConfig(t), config)
	require.NoError(t, err)
	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				stream, err := conn.AcceptStream(ctx)
				if err != nil {
					return
				}
				_, _ = io.Copy(stream, stream)
			}()
		}
	}()
	return udp.Filter, socket.LocalAddr()
}

// clientTLSConfig is the TLS configuration of the test clients. With Chrome
// mode off, the client offers one key share, the hybrid X25519MLKEM768. That
// share takes almost all the room of an Initial packet, so the ClientHello
// fills two Initial packets, whatever the defaults of crypto/tls are. A client
// in Chrome mode ignores CurvePreferences and sends the key shares of Chrome,
// which include the same hybrid.
func clientTLSConfig() *tls.Config {
	return &tls.Config{
		ServerName:         "localhost",
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
	}
}

// TestWrapPacketConn_ConnectionSurvivesANewSourcePort puts the two grounds in
// front of quic-go itself. Both ends have the path manager off, as the Hysteria
// server and client have it. The client moves to a new socket three times in
// one connection, as it does at each port hop, and the connection must go on
// carrying data in both directions each time. The unit tests above say what the
// filter decides; this one says that the decision is enough for quic-go to keep
// the connection.
//
// In the first case the filter knows the address and the connection ID that
// the client sends. In the second the filter has forgotten the ID before each
// hop, and only the address is left to speak for the client. That is the state
// of a client with Chrome mode off after quic-go has moved it to an ID that was
// issued more than IdleTimeout before. The move takes thousands of packets, so
// the test puts the client in that state by hand.
//
// No packet of the connection may go to the decoy.
func TestWrapPacketConn_ConnectionSurvivesANewSourcePort(t *testing.T) {
	for _, tc := range []struct {
		name   string
		forget bool
	}{
		{name: "the filter knows the connection ID"},
		{name: "the filter has forgotten the connection ID", forget: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			relayed := &relayLog{}
			filter, server := filteredEchoServer(ctx, t, relayed)

			dcid, err := GenerateDCID(DerivePSK("alice:hunter2"), net.ParseIP("203.0.113.7"), 0)
			require.NoError(t, err)
			clientSocket := newRebindingConn(t)
			defer clientSocket.Close()
			tr := &quic.Transport{Conn: clientSocket}
			defer tr.Close()
			conn, err := tr.Dial(ctx, server, clientTLSConfig(),
				&quic.Config{InitialDestConnectionID: dcid, DisablePathManager: true})
			require.NoError(t, err)
			defer conn.CloseWithError(0, "")
			stream, err := conn.OpenStreamSync(ctx)
			require.NoError(t, err)
			require.NoError(t, stream.SetDeadline(time.Now().Add(10*time.Second)))

			echo := func(message string) {
				t.Helper()
				_, err := stream.Write([]byte(message))
				require.NoError(t, err, message)
				got := make([]byte, len(message))
				_, err = io.ReadFull(stream, got)
				require.NoError(t, err, message)
				require.Equal(t, message, string(got))
			}

			echo("before the first hop")
			for _, message := range []string{"after hop 1", "after hop 2", "after hop 3"} {
				if tc.forget {
					filter.forgetConnectionIDs()
				}
				before := clientSocket.LocalAddr().(*net.UDPAddr).Port
				clientSocket.rebind(t)
				require.NotEqual(t, before, clientSocket.LocalAddr().(*net.UDPAddr).Port, "the client must have moved")
				echo(message)
			}

			assert.Empty(t, relayed.all())
		})
	}
}

// lossyConn is a client socket that loses the first or the second Initial that
// the client writes, and loses it one time. The two carry the ClientHello. It
// gives the client no packet of the server before the second Initial is
// written, so that both carry the token: a client that has heard from the
// server writes the server's connection ID in the place of the token.
type lossyConn struct {
	net.PacketConn
	ctx    context.Context
	lose   int
	second chan struct{}

	mu       sync.Mutex
	initials int
	lostDCID []byte
}

func newLossyConn(ctx context.Context, conn net.PacketConn, lose int) *lossyConn {
	return &lossyConn{PacketConn: conn, ctx: ctx, lose: lose, second: make(chan struct{})}
}

func (c *lossyConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	dcid, isInitial, err := ParseDCID(p)
	if err != nil || dcid == nil || !isInitial {
		return c.PacketConn.WriteTo(p, addr)
	}
	c.mu.Lock()
	c.initials++
	count := c.initials
	if count == c.lose {
		c.lostDCID = dcid
	}
	c.mu.Unlock()
	if count == 2 {
		defer close(c.second)
	}
	if count == c.lose {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *lossyConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return n, addr, err
	}
	select {
	case <-c.second:
		return n, addr, nil
	case <-c.ctx.Done():
		return 0, nil, c.ctx.Err()
	}
}

func (c *lossyConn) lost() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lostDCID
}

// echoOnce opens a stream on conn, writes a message and reads it back.
func echoOnce(ctx context.Context, t *testing.T, conn *quic.Conn) {
	t.Helper()
	stream, err := conn.OpenStreamSync(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.SetDeadline(time.Now().Add(10*time.Second)))
	message := "after the handshake"
	_, err = stream.Write([]byte(message))
	require.NoError(t, err)
	got := make([]byte, len(message))
	_, err = io.ReadFull(stream, got)
	require.NoError(t, err)
	require.Equal(t, message, string(got))
}

// TestWrapPacketConn_HandshakeSurvivesALostInitial loses one of the two Initial
// packets that carry the ClientHello, for the default client, which has Chrome
// mode on, and for one with Chrome mode off. The server acknowledges the packet
// that arrives, and the client sends the lost part again in an Initial that
// carries the server's connection ID where the first flight carried the token.
// The handshake must complete, and no packet of it may go to the decoy.
func TestWrapPacketConn_HandshakeSurvivesALostInitial(t *testing.T) {
	for _, tc := range []struct {
		name   string
		chrome bool
		lose   int
	}{
		{name: "Chrome mode, first Initial lost", chrome: true, lose: 1},
		{name: "Chrome mode, second Initial lost", chrome: true, lose: 2},
		{name: "Chrome mode off, first Initial lost", lose: 1},
		{name: "Chrome mode off, second Initial lost", lose: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			relayed := &relayLog{}
			_, server := filteredEchoServer(ctx, t, relayed)

			dcid, err := GenerateDCID(DerivePSK("alice:hunter2"), net.ParseIP("203.0.113.7"), 0)
			require.NoError(t, err)
			socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			defer socket.Close()
			lossy := newLossyConn(ctx, socket, tc.lose)
			tr := &quic.Transport{Conn: lossy}
			if tc.chrome {
				tr.ConnectionIDGenerator = quic.ZeroLengthConnectionIDGenerator{}
			}
			defer tr.Close()
			conn, err := tr.Dial(ctx, server, clientTLSConfig(),
				&quic.Config{InitialDestConnectionID: dcid, DisablePathManager: true, ChromeParrot: tc.chrome})
			require.NoError(t, err)
			defer conn.CloseWithError(0, "")
			echoOnce(ctx, t, conn)

			require.Equal(t, dcid, lossy.lost(), "the lost packet must be one of the two that carry the token")
			assert.Empty(t, relayed.all())
		})
	}
}

// clientInitialKeys derives the keys that protect the Initial packets of a
// client in QUIC version 1 (RFC 9001, section 5). They come from the
// destination connection ID of the client's first packet and from nothing else,
// so each host that has seen that packet has them.
func clientInitialKeys(t *testing.T, firstDCID []byte) (aead cipher.AEAD, iv []byte, headerProtection cipher.Block) {
	t.Helper()
	salt := []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
		0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
	}
	expand := func(secret []byte, label string, length int) []byte {
		label = "tls13 " + label
		info := string([]byte{byte(length >> 8), byte(length), byte(len(label))}) + label + "\x00"
		out, err := hkdf.Expand(sha256.New, secret, info, length)
		require.NoError(t, err)
		return out
	}
	initialSecret, err := hkdf.Extract(sha256.New, firstDCID, salt)
	require.NoError(t, err)
	clientSecret := expand(initialSecret, "client in", sha256.Size)
	block, err := aes.NewCipher(expand(clientSecret, "quic key", 16))
	require.NoError(t, err)
	aead, err = cipher.NewGCM(block)
	require.NoError(t, err)
	headerProtection, err = aes.NewCipher(expand(clientSecret, "quic hp", 16))
	require.NoError(t, err)
	return aead, expand(clientSecret, "quic iv", 12), headerProtection
}

// closingInitial is an Initial that ends a handshake: a QUIC version 1 Initial
// with a CONNECTION_CLOSE frame, protected with the keys of the handshake that
// firstDCID opened, as a host that saw the start of that handshake can make it.
// dcid is the destination connection ID in its header. The source connection ID
// has zero length, which is what a client in Chrome mode uses. The packet has
// the size that a server requires of an Initial.
func closingInitial(t *testing.T, firstDCID, dcid []byte) []byte {
	t.Helper()
	aead, iv, headerProtection := clientInitialKeys(t, firstDCID)
	const packetNumber = 7
	payload := make([]byte, 1200)
	payload[0] = 0x1c
	length := 2 + len(payload) + aead.Overhead()
	packet := []byte{0xC1, 0x00, 0x00, 0x00, 0x01, byte(len(dcid))}
	packet = append(packet, dcid...)
	packet = append(packet, 0x00, 0x00, byte(0x40|length>>8), byte(length), 0x00, packetNumber)
	packetNumberAt := len(packet) - 2
	nonce := append([]byte(nil), iv...)
	nonce[len(nonce)-1] ^= packetNumber
	packet = aead.Seal(packet, nonce, payload, packet)
	mask := make([]byte, aes.BlockSize)
	headerProtection.Encrypt(mask, packet[packetNumberAt+4:packetNumberAt+4+aes.BlockSize])
	packet[0] ^= mask[0] & 0x0f
	packet[packetNumberAt] ^= mask[1]
	packet[packetNumberAt+1] ^= mask[2]
	return packet
}

// unreadableHandshakePacket is a QUIC version 1 Handshake packet for dcid whose
// body no key opens. Its Length field is correct, so a server finds the packet
// that follows it in the same datagram.
func unreadableHandshakePacket(dcid []byte) []byte {
	body := make([]byte, 40)
	p := append(longHeaderPacket(0xE0, quicVersion1, dcid), 0x00, byte(len(body)))
	return append(p, body...)
}

// serverConnectionID returns the source connection ID of a QUIC version 1
// long-header packet, which is the connection ID that a server gives itself in
// a handshake.
func serverConnectionID(packet []byte) ([]byte, bool) {
	dcid, _, err := ParseDCID(packet)
	if err != nil || dcid == nil || longHeaderVersion(packet) != quicVersion1 {
		return nil, false
	}
	at := 6 + len(dcid)
	if len(packet) < at+1 || len(packet) < at+1+int(packet[at]) {
		return nil, false
	}
	return append([]byte(nil), packet[at+1:at+1+int(packet[at])]...), true
}

// heldConn is a client socket for a handshake that the test holds open. It
// loses the first Initial that the client writes, so that the server has a
// connection but not the whole ClientHello, and it loses each Initial after the
// second until release is closed. It reports the connection ID that the server
// gives itself in its first packet.
type heldConn struct {
	net.PacketConn
	release  chan struct{}
	serverID chan []byte

	mu       sync.Mutex
	initials int
}

func newHeldConn(conn net.PacketConn) *heldConn {
	return &heldConn{PacketConn: conn, release: make(chan struct{}), serverID: make(chan []byte, 1)}
}

func (c *heldConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	dcid, isInitial, err := ParseDCID(p)
	if err != nil || dcid == nil || !isInitial {
		return c.PacketConn.WriteTo(p, addr)
	}
	c.mu.Lock()
	c.initials++
	count := c.initials
	c.mu.Unlock()
	lose := count == 1
	if count > 2 {
		select {
		case <-c.release:
		default:
			lose = true
		}
	}
	if lose {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *heldConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return n, addr, err
	}
	if id, ok := serverConnectionID(p[:n]); ok {
		select {
		case c.serverID <- id:
		default:
		}
	}
	return n, addr, nil
}

// injectedInitial is a datagram that a host sends into the open handshake of a
// client. It holds an Initial that ends the handshake if the server reads it.
type injectedInitial struct {
	// underToken puts the client's token in the header as the destination
	// connection ID. If it is false, the header has the connection ID that the
	// server gave itself.
	underToken bool
	// afterHandshakePacket puts a Handshake packet in front of the Initial, in
	// the same datagram.
	afterHandshakePacket bool
	// fromClient sends the datagram from the socket of the client. If it is
	// false, the datagram comes from another socket, which has the IP address
	// of the client and another port.
	fromClient bool
}

// dialWithInjectedInitial dials server as a client in Chrome mode does, with a
// valid token, and holds the handshake open after the server's first answer.
// It sends the datagram that inject describes to the server, lets the
// handshake continue, and returns the result of the dial. The dial has limit
// as its time limit.
func dialWithInjectedInitial(ctx context.Context, t *testing.T, server net.Addr, inject injectedInitial, limit time.Duration) (*quic.Conn, error) {
	t.Helper()
	token, err := GenerateDCID(DerivePSK("alice:hunter2"), net.ParseIP("203.0.113.7"), 0)
	require.NoError(t, err)
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = socket.Close() })
	held := newHeldConn(socket)
	tr := &quic.Transport{Conn: held, ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{}}
	t.Cleanup(func() { _ = tr.Close() })

	type dialResult struct {
		conn *quic.Conn
		err  error
	}
	dialCtx, stop := context.WithTimeout(ctx, limit)
	t.Cleanup(stop)
	done := make(chan dialResult, 1)
	go func() {
		conn, err := tr.Dial(dialCtx, server, clientTLSConfig(),
			&quic.Config{InitialDestConnectionID: token, DisablePathManager: true, ChromeParrot: true})
		done <- dialResult{conn: conn, err: err}
	}()

	var serverID []byte
	select {
	case serverID = <-held.serverID:
	case result := <-done:
		if result.err == nil {
			_ = result.conn.CloseWithError(0, "")
		}
		t.Fatalf("the dial ended before the server answered: %v", result.err)
	}
	dcid := serverID
	if inject.underToken {
		dcid = token
	}
	datagram := closingInitial(t, token, dcid)
	if inject.afterHandshakePacket {
		datagram = append(unreadableHandshakePacket(dcid), datagram...)
	}
	var from net.PacketConn = socket
	if !inject.fromClient {
		other, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		t.Cleanup(func() { _ = other.Close() })
		from = other
	}
	_, err = from.WriteTo(datagram, server)
	require.NoError(t, err)
	time.Sleep(200 * time.Millisecond)
	close(held.release)

	result := <-done
	return result.conn, result.err
}

// TestWrapPacketConn_AnInitialFromAnotherAddressStaysOutOfAHandshake is the
// attack that the address pin stops. A client loses the first of its two
// Initial packets, so the server has a connection for it and waits for the rest
// of the ClientHello. A second sender has seen the client's token, so it has
// the keys of the client's Initial packets, and it sends the server an Initial
// that ends the handshake. It sends from the IP address of the client and from
// another port, which is the source that is nearest to the client's own. The
// filter lets that Initial pass in each of the three forms here, and it must:
// in the first two the datagram carries the server's connection ID, as the
// client's own packets do, and in the third it comes from an IP address that
// is authenticated. quic-go must drop the Initial, because it does not come
// from the address and port that opened the connection, and the client's
// handshake must complete.
//
// The last three cases send the same datagrams from the client's own socket.
// The handshake must then end, which shows that each datagram is one that the
// server reads, and that only its source keeps it out.
func TestWrapPacketConn_AnInitialFromAnotherAddressStaysOutOfAHandshake(t *testing.T) {
	for _, tc := range []struct {
		name   string
		inject injectedInitial
	}{
		{name: "the server's connection ID, from another port"},
		{
			name:   "the server's connection ID, after a Handshake packet, from another port",
			inject: injectedInitial{afterHandshakePacket: true},
		},
		{
			name:   "the token, after a Handshake packet, from another port",
			inject: injectedInitial{underToken: true, afterHandshakePacket: true},
		},
		{
			name:   "the server's connection ID, from the client's socket",
			inject: injectedInitial{fromClient: true},
		},
		{
			name:   "the server's connection ID, after a Handshake packet, from the client's socket",
			inject: injectedInitial{afterHandshakePacket: true, fromClient: true},
		},
		{
			name:   "the token, after a Handshake packet, from the client's socket",
			inject: injectedInitial{underToken: true, afterHandshakePacket: true, fromClient: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			t.Cleanup(cancel)
			relayed := &relayLog{}
			_, server := filteredEchoServer(ctx, t, relayed)

			if tc.inject.fromClient {
				conn, err := dialWithInjectedInitial(ctx, t, server, tc.inject, 2*time.Second)
				if err == nil {
					_ = conn.CloseWithError(0, "")
				}
				require.ErrorIs(t, err, context.DeadlineExceeded, "the server must read this Initial when it comes from the client's socket")
				return
			}
			conn, err := dialWithInjectedInitial(ctx, t, server, tc.inject, 10*time.Second)
			require.NoError(t, err)
			defer conn.CloseWithError(0, "")
			echoOnce(ctx, t, conn)
			assert.Empty(t, relayed.all())
		})
	}
}

// TestWrapPacketConn_AnIssuedConnectionIDCannotOpenAConnection puts the answer
// of acceptInitial in front of quic-go itself. The filter issues a connection
// ID that no connection holds, which is the state of an ID whose connection has
// ended. The client dials with that ID and no token. The filter lets the first
// Initial pass, and quic-go opens a connection for it unless the filter
// refuses. The dial must run into its time limit, and the filter must forget
// the ID, so that the packets which the client sends again go to the decoy.
func TestWrapPacketConn_AnIssuedConnectionIDCannotOpenAConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	relayed := &relayLog{}
	filter, server := filteredEchoServer(ctx, t, relayed)

	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer socket.Close()
	tr := &quic.Transport{Conn: socket}
	defer tr.Close()

	issued := issueConnectionID(t, filter)
	require.True(t, filter.knowsConnectionID(issued))
	limited, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	conn, err := tr.Dial(limited, server, clientTLSConfig(),
		&quic.Config{InitialDestConnectionID: issued.Bytes(), DisablePathManager: true})
	if err == nil {
		_ = conn.CloseWithError(0, "")
	}
	require.ErrorIs(t, err, context.DeadlineExceeded)

	assert.False(t, filter.knowsConnectionID(issued), "quic-go must have asked the filter, and the filter must have forgotten the ID")
	reasons := relayed.all()
	require.NotEmpty(t, reasons, "the packets that the client sends again must go to the decoy")
	for _, reason := range reasons {
		assert.Equal(t, "no configured secret matches the token", reason)
	}
}

type refusingAuthenticator struct{}

func (refusingAuthenticator) Authenticate(net.Addr, string, uint64) (bool, string) {
	return false, ""
}

// TestHysteriaServerLetsTheFilterConfigureIt runs the Hysteria server itself
// over the filter. The server finds ConfigureServer on its socket by the name
// and the signature of the method, so a difference between the two sides
// installs nothing and reports nothing. Each of the three settings must be in
// effect: the server must issue its connection IDs through the filter, it must
// refuse an Initial that carries such an ID and belongs to no connection, and
// it must keep an Initial from another source out of a client's handshake.
func TestHysteriaServerLetsTheFilterConfigureIt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	serverSocket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	relayed := &relayLog{}
	wrapped := WrapPacketConn(serverSocket, FilterConfig{
		Secrets:   map[string][]byte{"alice": DerivePSK("alice:hunter2")},
		RelayFunc: relayed.record,
	})
	udp, ok := wrapped.(*filterUDP)
	require.True(t, ok)
	s, err := server.NewServer(&server.Config{
		TLSConfig:     server.TLSConfig{Certificates: testTLSConfig(t).Certificates},
		Conn:          wrapped,
		Authenticator: refusingAuthenticator{},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	go func() { _ = s.Serve() }()

	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer socket.Close()
	tr := &quic.Transport{Conn: socket}
	defer tr.Close()

	dcid, err := GenerateDCID(DerivePSK("alice:hunter2"), net.ParseIP("203.0.113.7"), 0)
	require.NoError(t, err)
	first, err := tr.Dial(ctx, serverSocket.LocalAddr(), clientTLSConfig(),
		&quic.Config{InitialDestConnectionID: dcid, DisablePathManager: true})
	require.NoError(t, err)
	defer first.CloseWithError(0, "")
	udp.Filter.authMu.Lock()
	issuedIDs := len(udp.Filter.cidSet)
	udp.Filter.authMu.Unlock()
	require.NotZero(t, issuedIDs, "the server must issue its connection IDs through the filter")

	second, err := dialWithInjectedInitial(ctx, t, serverSocket.LocalAddr(), injectedInitial{}, 5*time.Second)
	require.NoError(t, err, "the server must drop an Initial from another port in a client's handshake")
	defer second.CloseWithError(0, "")
	assert.Empty(t, relayed.all(), "the filter must have let each packet of the two handshakes pass")

	issued := issueConnectionID(t, udp.Filter)
	limited, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	third, err := tr.Dial(limited, serverSocket.LocalAddr(), clientTLSConfig(),
		&quic.Config{InitialDestConnectionID: issued.Bytes(), DisablePathManager: true})
	if err == nil {
		_ = third.CloseWithError(0, "")
	}
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.False(t, udp.Filter.knowsConnectionID(issued), "the server must ask the filter before an Initial opens a connection")
}

// TestWrapPacketConn_AnotherQUICVersionCannotOpenAConnection puts the version
// rule in front of quic-go itself. A client authenticates with a token and then
// dials a second time from the same socket, in QUIC version 2 and with no
// token. The server's quic-go accepts version 2, so the second connection opens
// unless the filter keeps its packets from quic-go, and the dial must run into
// its time limit.
func TestWrapPacketConn_AnotherQUICVersionCannotOpenAConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	relayed := &relayLog{}
	_, server := filteredEchoServer(ctx, t, relayed)

	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer socket.Close()
	tr := &quic.Transport{Conn: socket}
	defer tr.Close()

	dcid, err := GenerateDCID(DerivePSK("alice:hunter2"), net.ParseIP("203.0.113.7"), 0)
	require.NoError(t, err)
	first, err := tr.Dial(ctx, server, clientTLSConfig(), &quic.Config{InitialDestConnectionID: dcid, DisablePathManager: true})
	require.NoError(t, err)
	defer first.CloseWithError(0, "")

	limited, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	second, err := tr.Dial(limited, server, clientTLSConfig(), &quic.Config{Versions: []quic.Version{quic.Version2}})
	if err == nil {
		_ = second.CloseWithError(0, "")
	}
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Contains(t, relayed.all(), "long header of a QUIC version other than 1")
}

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h3"},
	}
}

// The end-to-end guard, and the one that would have caught the crash instead of
// letting a server find it. Everything else here asserts what quic-go is
// believed to do with this connection; this hands it to quic-go and lets it
// decide. Twice now that belief has been wrong -- first that satisfying
// OOBCapablePacketConn was enough, then that the OOB read path went through
// ReadMsgUDP -- and both times the compile-time assertions were perfectly happy.
func TestWrapPacketConn_QuicGoAcceptsTheWrappedConn(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	wrapped := WrapPacketConn(conn, FilterConfig{Secrets: map[string][]byte{"alice": DerivePSK("alice:hunter2")}})
	defer wrapped.Close()

	ln, err := quic.Listen(wrapped, testTLSConfig(t), nil)
	require.NoError(t, err)
	defer ln.Close()
}

func TestProcessPacket_PortHopViaServerCID(t *testing.T) {
	psk := DerivePSK("alice:hunter2")
	serverIP := net.ParseIP("203.0.113.7")
	rl := NewRateLimiter(3, time.Minute)
	f := newTestFilter(FilterConfig{
		Secrets:     map[string][]byte{"alice": psk},
		ServerIPs:   []net.IP{serverIP},
		RateLimiter: rl,
	})

	tr := &quic.Transport{}
	f.ConfigureServer(tr, &quic.Config{})
	gen := tr.ConnectionIDGenerator
	require.Equal(t, DCIDLen, gen.ConnectionIDLen())
	srvCID, err := gen.GenerateConnectionID()
	require.NoError(t, err)

	dcid, err := GenerateDCID(psk, serverIP, 0)
	require.NoError(t, err)
	src1 := &net.UDPAddr{IP: net.ParseIP("198.51.100.4"), Port: 41000}
	require.True(t, f.processPacket(initialPacket(dcid), src1, nil))

	// Client hops across several new source UDP ports carrying the server CID.
	shortPkt := append([]byte{0x40}, srvCID.Bytes()...)
	shortPkt = append(shortPkt, 0x99, 0x88)
	for hop := 0; hop < 5; hop++ {
		hoppedSrc := &net.UDPAddr{IP: net.ParseIP("198.51.100.4"), Port: 42000 + hop}
		assert.True(t, f.processPacket(shortPkt, hoppedSrc, nil), "hop %d must pass via server CID", hop)
	}
	assert.False(t, rl.IsRateLimited("198.51.100.4"), "valid port hops must never trip the per-IP rate limiter")

	// A random short-header probe with an unknown CID, from an address that has
	// not authenticated, must still be rejected rather than handed to quic-go.
	probeSrc := &net.UDPAddr{IP: net.ParseIP("198.51.100.5"), Port: 59999}
	probePkt := []byte{0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	assert.False(t, f.processPacket(probePkt, probeSrc, nil), "unknown CID from an unauthenticated address must still be rejected")

	// Once IdleTimeout elapses without traffic, the server CID expires too.
	var cid [DCIDLen]byte
	copy(cid[:], srvCID.Bytes())
	idle := time.Now().Add(-f.config.IdleTimeout)
	f.authMu.Lock()
	f.cidSet[cid] = idle
	f.authSet["198.51.100.4"] = idle
	f.authMu.Unlock()
	expiredSrc := &net.UDPAddr{IP: net.ParseIP("198.51.100.4"), Port: 43000}
	assert.False(t, f.processPacket(shortPkt, expiredSrc, nil), "expired server CID must be rejected")
}
