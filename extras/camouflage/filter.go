package camouflage

import (
	"crypto/rand"
	"net"
	"sync"
	"syscall"
	"time"

	quic "github.com/apernet/quic-go"
	"golang.org/x/net/ipv4"
)

// AlertFunc is called when a suspicious event is detected.
// label identifies the matched secret partition (empty if no match).
type AlertFunc func(srcAddr net.Addr, reason, label string)

// FilterConfig configures the camouflage packet filter.
type FilterConfig struct {
	Secrets map[string][]byte // label -> PSK

	// ServerIPs are the addresses clients are expected to have minted their
	// tokens against. Empty skips the server_id check entirely.
	//
	// Naming any address at all turns the check on; naming the right ones is
	// then only half the job, because a server on the wildcard also answers at
	// addresses the operator never wrote down. The address a packet actually
	// arrived on is accepted alongside these -- see expectedServerIPs.
	ServerIPs      []net.IP
	TimeBucketSize time.Duration // 0 = DefaultTimeBucket
	RateLimiter    *RateLimiter
	UDPRelay       *UDPRelay
	AlertFunc      AlertFunc

	// RelayFunc, if set, is called for every packet handed to the decoy rather
	// than to quic-go. It exists because that decision is otherwise completely
	// silent: a client whose secret or address disagrees with this server is
	// treated exactly like a probe, so the operator sees an unreachable server
	// and the server sees nothing worth reporting. Called on the receive path
	// once per rejected packet, so it is meant for a debug-level log.
	RelayFunc func(srcAddr net.Addr, reason string)

	// IdleTimeout controls how long an authenticated source is remembered
	// after its last seen packet. Aligns with QUIC MaxIdleTimeout.
	IdleTimeout time.Duration
}

// Filter is a net.PacketConn wrapper that sits in front of quic-go.
// It verifies DCID-based authentication on Initial packets, tracks
// authenticated sources, and relays unrecognized traffic to a real server.
// Only used when Salamander is NOT configured.
type Filter struct {
	conn   net.PacketConn
	config FilterConfig

	// replay detection: DCID -> first source that used it
	replayMu     sync.Mutex
	replayMap    map[[DCIDLen]byte]string // DCID -> srcAddr string
	replayBucket uint64                   // current time bucket when map was last reset

	// authenticated source and server-issued connection ID tracking.
	//
	// A packet that is not an Initial passes if its source IP is authenticated
	// (authSet) or if it carries a connection ID that this server issued
	// (cidSet). An Initial passes on such an ID as well, and never on the
	// address. processPacket says what each of the two is for and what it
	// costs.
	authMu  sync.Mutex
	authSet map[string]time.Time        // source IP -> last seen
	cidSet  map[[DCIDLen]byte]time.Time // server-issued CID -> last seen

	done chan struct{}
}

// WrapPacketConn creates a camouflage filter wrapping conn.
// The returned net.PacketConn is the socket of the QUIC server. A server that
// builds its own quic.Transport over it passes that transport and its
// quic.Config to the ConfigureServer method of the returned value, before it
// listens. That lets the filter know the connection IDs of the server. It also
// makes quic-go refuse to open a connection for an Initial that has no valid
// token, and drop an Initial that does not come from the address and port that
// opened its connection.
func WrapPacketConn(conn net.PacketConn, config FilterConfig) net.PacketConn {
	if config.IdleTimeout <= 0 {
		config.IdleTimeout = 30 * time.Second
	}
	if config.TimeBucketSize <= 0 {
		config.TimeBucketSize = DefaultTimeBucket
	}
	f := &Filter{
		conn:      conn,
		config:    config,
		replayMap: make(map[[DCIDLen]byte]string),
		authSet:   make(map[string]time.Time),
		cidSet:    make(map[[DCIDLen]byte]time.Time),
		done:      make(chan struct{}),
	}
	go f.authCleanupLoop()
	if udpConn, ok := conn.(*net.UDPConn); ok {
		return &filterUDP{Filter: f, UDPConn: udpConn}
	}
	return f
}

// ConfigureServer sets up tr and config, the transport and the configuration
// of the QUIC server that reads from this filter. The server calls it before
// it listens. It makes three settings. The first is safe only together with
// the other two:
//
//   - a connection ID generator that mints 8-byte server connection IDs and
//     registers each with this filter, so that a packet which carries one
//     passes from an address that the filter does not know yet. processPacket
//     lets an Initial pass on a registered ID as well;
//   - the question that quic-go asks before an Initial opens a connection,
//     which acceptInitial answers. Only this keeps such an Initial from
//     opening a connection after the one that held the ID has ended;
//   - PinHandshakeAddress, which makes a connection of the server drop each
//     Initial that does not come from the address and port that opened it.
//     Only this keeps such an Initial, from a host that has seen the start of
//     a handshake, out of that handshake.
//
// The server must not use Retry: after a Retry, the client's Initial carries
// the ID of the Retry packet, which is not a token, and acceptInitial refuses
// it.
func (f *Filter) ConfigureServer(tr *quic.Transport, config *quic.Config) {
	tr.ConnectionIDGenerator = filterCIDGenerator{filter: f}
	tr.AcceptInitial = f.acceptInitial
	config.PinHandshakeAddress = true
}

// acceptInitial says if an Initial that belongs to no connection may open one:
// only if its destination connection ID is a valid token.
//
// quic-go asks after its own search found no connection for the ID, at the one
// place where it opens a connection. That makes this the check that holds
// without a condition on timing. processPacket decides when the packet is
// read, quic-go searches for the connection later, and a connection can end in
// between.
//
// A refusal is also how the filter learns that an ID it issued has ended:
// quic-go has found no connection for it, so the filter forgets it, and the
// next Initial that carries it goes to the decoy.
//
// Only the HMAC is checked, for the current and the previous time bucket. The
// check of server_id needs the address that the packet was sent to, and the
// check of replay needs the address and port that it came from. quic-go passes
// neither, so both checks stay in processPacket. Each token that processPacket
// accepts is thus accepted here, with one exception: a token whose second time
// bucket ends between the two checks. The client sends that packet again, and
// processPacket then refuses it as it refuses each token that is too old. An
// ID that this server issued is 8 random bytes, so it is a valid token no more
// frequently than a blind guess is.
func (f *Filter) acceptInitial(destConnID quic.ConnectionID) bool {
	dcid := destConnID.Bytes()
	if VerifyDCIDAny(f.config.Secrets, nil, dcid, f.config.TimeBucketSize).Matched() {
		return true
	}
	if len(dcid) == DCIDLen {
		var cid [DCIDLen]byte
		copy(cid[:], dcid)
		f.forgetCID(cid)
	}
	return false
}

type filterCIDGenerator struct {
	filter *Filter
}

func (g filterCIDGenerator) ConnectionIDLen() int { return DCIDLen }

func (g filterCIDGenerator) GenerateConnectionID() (quic.ConnectionID, error) {
	var raw [DCIDLen]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return quic.ConnectionID{}, err
	}
	g.filter.registerCID(raw)
	return quic.ConnectionIDFromBytes(raw[:]), nil
}

// packetInfoConn is implemented by composite transports (such as faketcp.DualPacketConn)
// that are not a bare *net.UDPConn but still report per-packet arrival metadata and
// whether an unauthenticated packet may be relayed to the UDP decoy.
type packetInfoConn interface {
	ReadFromWithInfo(p, oob []byte) (n, oobn int, addr net.Addr, localDst net.IP, allowDecoyRelay bool, err error)
}

// ReadFrom implements net.PacketConn. It reads from the underlying connection,
// applies the verification pipeline, and only returns packets destined for
// quic-go (accepted packets). Relayed/rejected packets are handled internally.
func (f *Filter) ReadFrom(p []byte) (int, net.Addr, error) {
	if pic, ok := f.conn.(packetInfoConn); ok {
		var oob [128]byte
		for {
			n, oobn, addr, localDst, allowRelay, err := pic.ReadFromWithInfo(p, oob[:])
			if err != nil {
				return n, addr, err
			}
			if f.processPacketFull(p[:n], addr, oob[:oobn], localDst, allowRelay) {
				return n, addr, nil
			}
		}
	}
	for {
		n, addr, err := f.conn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		// No control message on this path: quic-go only calls ReadFrom when it
		// could not take the OOB path, and then there is no packet info to be
		// had. The decoy falls back to an ordinary write.
		if f.processPacket(p[:n], addr, nil) {
			return n, addr, nil
		}
	}
}

func (f *Filter) WriteTo(p []byte, addr net.Addr) (int, error) {
	return f.conn.WriteTo(p, addr)
}

func (f *Filter) Close() error {
	close(f.done)
	return f.conn.Close()
}

func (f *Filter) LocalAddr() net.Addr                { return f.conn.LocalAddr() }
func (f *Filter) SetDeadline(t time.Time) error      { return f.conn.SetDeadline(t) }
func (f *Filter) SetReadDeadline(t time.Time) error  { return f.conn.SetReadDeadline(t) }
func (f *Filter) SetWriteDeadline(t time.Time) error { return f.conn.SetWriteDeadline(t) }

func (f *Filter) SetReadBuffer(bytes int) error {
	if sb, ok := f.conn.(interface{ SetReadBuffer(int) error }); ok {
		return sb.SetReadBuffer(bytes)
	}
	return nil
}

func (f *Filter) SetWriteBuffer(bytes int) error {
	if sb, ok := f.conn.(interface{ SetWriteBuffer(int) error }); ok {
		return sb.SetWriteBuffer(bytes)
	}
	return nil
}

// processPacket runs the full verification pipeline. Returns true if the
// packet should be delivered to quic-go, false if it was relayed/dropped.
//
// A packet that is not an Initial passes on either of two grounds: its source
// IP address is authenticated, or it carries a connection ID that this server
// issued. The source port is no part of either, because the port of a live
// connection is not stable: a client that hops ports opens a new socket for
// each hop, and a NAT can move a connection to a new port of the same address.
//
// The address ground is there because the connection ID does not always speak
// for the client. The filter forgets an ID that no packet has carried for
// IdleTimeout, and quic-go moves a client that stores more than two IDs, as
// one with Chrome mode off does, to an ID it was issued earlier after some
// thousands of packets. If that ID was issued more than IdleTimeout before,
// the filter has forgotten it. A filter that then knew the client by address
// and port would hand every packet after its next hop to the decoy, which ends
// the connection, and would count each short-header one against the client
// until the rate limiter shut its address out. The connection ID ground is
// there for a client whose address itself changes: its packets still pass if
// the filter knows the ID they carry, and the first of them authenticates the
// new address. If such a client has moved to an ID that the filter has
// forgotten, neither ground speaks for it and the connection ends.
//
// The cost of the address ground is what a host that shares an address with a
// client gets. While the address is authenticated and not rate limited, a
// short-header packet and a version 1 long-header packet that is not an
// Initial pass to quic-go from any of its ports. quic-go answers such a
// short-header packet with a stateless reset if it is longer than 42 bytes,
// has the fixed bit set and names no connection, unless the server has resets
// turned off, and drops the others that name no connection without an answer.
// Each packet that passes also renews the address for IdleTimeout, so the
// address stays authenticated for as long as such packets keep arriving, not
// only for as long as the client stays. The cost of the connection ID ground
// is that an ID crosses the network in clear: a host that has seen a packet of
// a connection can send its ID from an address of its own, and that address is
// then authenticated too. On either ground, a copy of one of the client's own
// packets that arrives before the original makes quic-go send that
// connection's packets to the sender of the copy until the client's next
// packet arrives. The server runs with no path validation, which is what lets
// a hop work.
//
// Neither ground is trusted with a new connection: only a valid token opens
// one, whatever the source of the packet. A token stays with the address and
// port that first showed it in a time bucket: it crosses the network in clear
// as well, so a host that shares the address and can see the client's packets
// could otherwise open a connection of its own with it. A client that hops
// before it has heard from the server, and sends its first packet again from
// the new port, is therefore reported as a replay if a packet from the old
// port has arrived in the same time bucket, and that packet goes to the decoy.
//
// A version 1 Initial passes on the connection ID ground also, and never on
// the address ground. Unlike a packet that is not an Initial, it does not
// authenticate the address that it comes from. It has to pass: a client uses
// its token only until the first packet from the server arrives, and each
// Initial that it sends after that carries the ID that the server issued (RFC
// 9000, section 7.2). Some of them acknowledge the server's Initial packets.
// Others repeat a part of the client's first flight that was lost. Without
// them, the handshake of a client whose ClientHello fills two packets ends
// when either packet is lost and the server's acknowledgement of the other
// arrives before the client's first probe timeout.
//
// The filter cannot decide what such an Initial may do, and it does not try.
// It reads the first packet of a datagram. A quic-go connection also processes
// the packets that follow it, if they carry the same connection ID and QUIC
// version, so an Initial can follow a packet of another type. And the keys of
// Initial packets come from the token, so a host that has seen the start of a
// handshake has them, and can make an Initial that the server reads. quic-go
// decides, with the two settings that ConfigureServer makes on it:
//
//   - A connection of the server drops each Initial that does not come from
//     the address and port that opened the connection. A host that has seen
//     the start of a handshake must thus forge the client's address and port
//     to put a part of a ClientHello, or a CONNECTION_CLOSE frame, into that
//     handshake. This holds for an Initial that carries the server's ID, for
//     one that carries the token again, and for one that follows another
//     packet in its datagram. A client that hops after it has heard from the
//     server, and still has an Initial to send, sends it from a port that did
//     not open the connection, and quic-go drops it.
//   - An Initial cannot open a connection on an ID that the server issued. If
//     quic-go knows no connection for the ID, it asks acceptInitial before it
//     opens one, and acceptInitial refuses an ID that is not a token and makes
//     the filter forget it. The filter cannot make that check here, because
//     quic-go searches for the connection after the filter has decided, and
//     the connection can end in between.
//
// For three probe timeouts after a connection has closed with a
// CONNECTION_CLOSE frame, quic-go still knows its IDs. It drops a packet that
// carries one of them, or, if the server sent the frame, it can answer with a
// copy of its CONNECTION_CLOSE packet. It forgets the IDs of a connection that
// ends by a timeout immediately. An Initial that quic-go drops before it asks
// acceptInitial, as it drops one in a datagram shorter than 1200 bytes, opens
// no connection and gets no answer, and the filter keeps the ID.
//
// A long header of any other QUIC version goes to the decoy before its type is
// used, because the meaning of the type bits belongs to the version: a version
// 2 Initial reads as a packet that is not one, and quic-go accepts version 2.
//
// oob is the control message this packet arrived with, or nil. It says which of
// this host's addresses the packet was sent to, which both the decoy reply path
// and the server_id check need -- see expectedServerIPs and replySourceOOB.
func (f *Filter) processPacket(data []byte, src net.Addr, oob []byte) bool {
	return f.processPacketFull(data, src, oob, nil, true)
}

func (f *Filter) processPacketFull(data []byte, src net.Addr, oob []byte, localDst net.IP, allowRelay bool) bool {
	srcKey := src.String()
	srcIP := sourceIP(src)

	// Step 0: rate limit check
	if f.config.RateLimiter != nil && f.config.RateLimiter.IsRateLimited(srcIP) {
		f.relay(data, src, oob, "rate limited, not re-checked", allowRelay)
		return false
	}

	// Step 1: parse QUIC header
	dcid, isInitial, err := ParseDCID(data)
	if err != nil {
		f.recordFailure(srcIP)
		f.relay(data, src, oob, "unparseable QUIC header", allowRelay)
		return false
	}

	if dcid != nil && longHeaderVersion(data) != quicVersion1 {
		f.recordFailure(srcIP)
		f.relay(data, src, oob, "long header of a QUIC version other than 1", allowRelay)
		return false
	}

	// Step 2: non-Initial packets -> check server-issued CID or auth set
	if !isInitial {
		if dcid == nil {
			// Short header: 1-byte flags followed by the server-chosen DCID.
			var hasCID bool
			if len(data) >= 1+DCIDLen {
				var cid [DCIDLen]byte
				copy(cid[:], data[1:1+DCIDLen])
				hasCID = f.touchCID(cid)
			}
			hasSrc := f.isAuthenticated(srcIP)
			if hasCID {
				if !hasSrc {
					f.markAuthenticated(srcIP)
				}
				return true
			}
			if hasSrc {
				return true
			}
			f.recordFailure(srcIP)
			f.relay(data, src, oob, "short header from an unauthenticated source", allowRelay)
			return false
		}
		// Long header but not Initial (Handshake, 0-RTT).
		var hasCID bool
		if len(dcid) == DCIDLen {
			var cid [DCIDLen]byte
			copy(cid[:], dcid)
			hasCID = f.touchCID(cid)
		}
		hasSrc := f.isAuthenticated(srcIP)
		if hasCID {
			if !hasSrc {
				f.markAuthenticated(srcIP)
			}
			return true
		}
		if hasSrc {
			return true
		}
		f.relay(data, src, oob, "non-Initial long header from an unauthenticated source", allowRelay)
		return false
	}

	// Step 3: Initial packet -> server-issued CID, or DCID verification
	if len(dcid) == DCIDLen {
		var cid [DCIDLen]byte
		copy(cid[:], dcid)
		if f.touchCID(cid) {
			return true
		}
	}
	result := VerifyDCIDAny(f.config.Secrets, f.expectedServerIPsWithDst(oob, localDst), dcid, f.config.TimeBucketSize)

	if !result.Matched() {
		f.recordFailure(srcIP)
		f.relay(data, src, oob, "no configured secret matches the token", allowRelay)
		return false
	}

	// HMAC matched, so this is a holder of a real credential rather than a
	// probe. Reaching here means the token names neither a configured address
	// nor the one this packet was sent to, so the remaining explanations are a
	// client that mints against an address this server never sees -- a NAT or a
	// load balancer in front of it, which serverAddr exists to name -- or a
	// token genuinely replayed from another server.
	if !result.ServerIDMatch {
		if f.config.AlertFunc != nil {
			f.config.AlertFunc(src, "valid credential, but the token was minted against an address this server neither holds nor has configured -- name that address in serverAddr if a NAT or load balancer sits in front (otherwise: cross-server replay)", result.Label)
		}
		f.recordFailure(srcIP)
		f.relay(data, src, oob, "token minted against a different address", allowRelay)
		return false
	}

	// Step 4: replay detection
	var dcidKey [DCIDLen]byte
	copy(dcidKey[:], dcid)

	if f.isReplay(dcidKey, srcKey) {
		if f.config.AlertFunc != nil {
			f.config.AlertFunc(src, "DCID replay from different source", result.Label)
		}
		f.recordFailure(srcIP)
		f.relay(data, src, oob, "token already used by a different source", allowRelay)
		return false
	}

	// All checks passed -- authenticate this source
	f.markAuthenticated(srcIP)
	return true
}

// expectedServerIPs is the set of addresses a client's token is allowed to name.
//
// The configured addresses plus the one this packet was actually sent to. That
// second term is what makes "listen on all interfaces" mean it: a wildcard
// socket answers at every address the host has, an operator can only write down
// the ones they thought of, and the client mints against whichever one it
// dialled. Without it a server holding two addresses authenticates clients on
// the first and hands every client on the second to the decoy -- which looks,
// from the client, like a server that is simply not there, and from the server
// like nothing at all.
//
// The kernel is the authority for that second term and it is not spoofable: it
// is the destination the packet really carried, so the only addresses it can
// ever produce are ones this host already answers at.
//
// Configured addresses are still honoured, and still needed, for the case the
// arrival address cannot speak to -- a NAT or load balancer in front, where the
// address the client dialled is not the address the packet arrives on.
//
// Returning nil when nothing is configured keeps "serverAddr unset" meaning the
// check is off. Enabling it here on the strength of an address quic-go happens
// to hand us would switch on a rejection the operator never asked for, and its
// failure mode is silence.
func (f *Filter) expectedServerIPs(oob []byte) []net.IP {
	return f.expectedServerIPsWithDst(oob, nil)
}

func (f *Filter) expectedServerIPsWithDst(oob []byte, localDst net.IP) []net.IP {
	if len(f.config.ServerIPs) == 0 {
		return nil
	}
	ip := localDst
	if len(ip) == 0 {
		var ok bool
		ip, _, _, ok = localDstFromOOB(oob)
		if !ok {
			return f.config.ServerIPs
		}
	}
	// Full slice expression: append must copy rather than write into an array
	// shared with every other packet being processed.
	return append(f.config.ServerIPs[:len(f.config.ServerIPs):len(f.config.ServerIPs)], ip)
}

func (f *Filter) relay(data []byte, src net.Addr, oob []byte, reason string, allowDecoyRelay bool) {
	if f.config.RelayFunc != nil {
		f.config.RelayFunc(src, reason)
	}
	if allowDecoyRelay && f.config.UDPRelay != nil {
		f.config.UDPRelay.RelayPacket(data, src, oob)
	}
}

func (f *Filter) recordFailure(srcIP string) {
	if f.config.RateLimiter != nil {
		f.config.RateLimiter.RecordFailure(srcIP)
	}
}

// sourceIP strips the port from a packet source. The failure count and the
// authenticated set key on the result, so neither starts afresh when a peer
// changes its port.
func sourceIP(addr net.Addr) string {
	if ua, ok := addr.(*net.UDPAddr); ok && ua.IP != nil {
		return ua.IP.String()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func (f *Filter) isAuthenticated(src string) bool {
	f.authMu.Lock()
	defer f.authMu.Unlock()
	t, ok := f.authSet[src]
	if !ok {
		return false
	}
	if time.Since(t) >= f.config.IdleTimeout {
		delete(f.authSet, src)
		return false
	}
	f.authSet[src] = time.Now()
	return true
}

func (f *Filter) markAuthenticated(src string) {
	f.authMu.Lock()
	f.authSet[src] = time.Now()
	f.authMu.Unlock()
}

func (f *Filter) registerCID(cid [DCIDLen]byte) {
	f.authMu.Lock()
	if f.cidSet == nil {
		f.cidSet = make(map[[DCIDLen]byte]time.Time)
	}
	f.cidSet[cid] = time.Now()
	f.authMu.Unlock()
}

func (f *Filter) touchCID(cid [DCIDLen]byte) bool {
	f.authMu.Lock()
	defer f.authMu.Unlock()
	t, ok := f.cidSet[cid]
	if !ok {
		return false
	}
	if time.Since(t) >= f.config.IdleTimeout {
		delete(f.cidSet, cid)
		return false
	}
	f.cidSet[cid] = time.Now()
	return true
}

func (f *Filter) forgetCID(cid [DCIDLen]byte) {
	f.authMu.Lock()
	delete(f.cidSet, cid)
	f.authMu.Unlock()
}

func (f *Filter) isReplay(dcidKey [DCIDLen]byte, srcKey string) bool {
	f.replayMu.Lock()
	defer f.replayMu.Unlock()

	curBucket := currentTimeBucket(f.config.TimeBucketSize)
	if curBucket != f.replayBucket {
		// Bucket rotated -- flush old entries
		f.replayMap = make(map[[DCIDLen]byte]string)
		f.replayBucket = curBucket
	}

	prev, ok := f.replayMap[dcidKey]
	if !ok {
		f.replayMap[dcidKey] = srcKey
		return false
	}
	return prev != srcKey
}

func (f *Filter) authCleanupLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			f.authMu.Lock()
			now := time.Now()
			for src, t := range f.authSet {
				if now.Sub(t) > f.config.IdleTimeout {
					delete(f.authSet, src)
				}
			}
			for cid, t := range f.cidSet {
				if now.Sub(t) > f.config.IdleTimeout {
					delete(f.cidSet, cid)
				}
			}
			f.authMu.Unlock()
		case <-f.done:
			return
		}
	}
}

// filterUDP is what WrapPacketConn returns when the connection underneath is a
// real UDP socket, and the whole of its job is to keep quic-go on its
// out-of-band path.
//
// quic-go decides that once, at listener setup, by type assertion:
//
//	c, ok := pc.(OOBCapablePacketConn)
//	if !ok {
//		utils.DefaultLogger.Infof("PacketConn is not a net.UDPConn. ...")
//		return &basicConn{PacketConn: pc, supportsDF: supportsDF}, nil
//	}
//
// Landing on basicConn costs far more than "disabling optimizations" suggests.
// Without OOB there is no IP_PKTINFO, so quic-go never learns which local
// address a datagram arrived on and cannot send the reply from it; the kernel
// picks a source by route instead. On a single-homed server that is invisible,
// because the only available source is the right one. On a server holding two
// addresses it is fatal and completely silent -- a client dialling the second
// address receives answers from the first, discards them as coming from the
// wrong peer, and reports a timeout, while the server logs a healthy session
// throughout. Worse, the wrong source also stops the reply matching its own
// conntrack entry, so any policy routing keyed on a connection mark quietly
// stops applying too.
//
// A Multilink PPP bundle is that topology by construction: every link crosses a
// different concentrator address, so the deployment this feature exists to
// protect is precisely the one it breaks.
//
// UDPConn is a named field rather than embedded, deliberately. Embedding both
// it and *Filter would put ReadFrom, WriteTo, Close and the deadline setters at
// equal depth from two types, and Go then promotes neither -- the result
// satisfies net.PacketConn no better than it satisfies OOBCapablePacketConn.
type filterUDP struct {
	*Filter
	UDPConn *net.UDPConn
}

// SyscallConn exposes the raw socket, and the signature is the load-bearing
// part. quic-go asserts for "SyscallConn() (syscall.RawConn, error)" precisely;
// an earlier version of this returned (interface{}, error), which matches that
// assertion no better than having no method at all while reading, at a glance,
// as though the raw socket had been handed over.
func (f *filterUDP) SyscallConn() (syscall.RawConn, error) {
	return f.UDPConn.SyscallConn()
}

// SetReadBuffer and SetWriteBuffer are part of the same bargain: quic-go sizes
// the socket buffers through whichever of them the connection exposes, and a
// wrapper that hides them leaves the kernel defaults in place.
func (f *filterUDP) SetReadBuffer(bytes int) error  { return f.UDPConn.SetReadBuffer(bytes) }
func (f *filterUDP) SetWriteBuffer(bytes int) error { return f.UDPConn.SetWriteBuffer(bytes) }

// ReadMsgUDP is the out-of-band read path, and it runs the same verification
// ReadFrom does.
//
// Forwarding it straight to the socket is the obvious implementation and would
// disable camouflage outright: once quic-go has taken the OOB path it never
// calls ReadFrom again, so every probe would arrive at the QUIC stack
// unexamined while the filter sat in the call chain looking installed. The two
// read paths have to agree about what is allowed through, because which one is
// in use is quic-go's choice and not visible from here.
func (f *filterUDP) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	for {
		n, oobn, flags, addr, err = f.UDPConn.ReadMsgUDP(b, oob)
		if err != nil {
			return n, oobn, flags, addr, err
		}
		if f.Filter.processPacket(b[:n], addr, oob[:oobn]) {
			return n, oobn, flags, addr, nil
		}
	}
}

// WriteMsgUDP carries the control message quic-go built, which is where the
// source address for this reply is set -- the entire point of the exercise.
// Nothing is filtered on the way out; the send path has never been.
func (f *filterUDP) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	return f.UDPConn.WriteMsgUDP(b, oob, addr)
}

// ReadBatch is how quic-go actually reads once it is on the OOB path, and
// implementing it is what keeps this filter in that path at all.
//
// oobConn.ReadPacket calls batchConn.ReadBatch and never ReadMsgUDP, so the
// obvious reading -- that satisfying OOBCapablePacketConn is enough -- is wrong.
// A conn that is OOB-capable but not a batchConn gets handed to
// ipv4.NewPacketConn instead, and that costs twice over:
//
//   - it reads through the raw file descriptor, so every packet would arrive at
//     the QUIC stack unexamined and camouflage would be off while still looking
//     installed, and
//   - it type-asserts its argument to net.Conn without checking
//     (x/net ipv4/endpoint.go: "socket.NewConn(c.(net.Conn))"), which a filter
//     that is only a net.PacketConn does not satisfy, so it panics at listener
//     setup before reaching the first of those.
//
// The panic is the reason this is written down. It is also why nothing here
// implements net.Conn to make that assertion succeed: a Read method that did
// not filter would turn a crash on the first packet into a filter that is
// quietly not there, and of the two, the crash is the one an operator can act
// on.
//
// One message per call rather than a real batch. The syscall amortisation is
// the whole point of batching and it is not available here -- verification is
// per packet, and reading a batch straight from the descriptor is precisely
// what must not happen. A server running camouflage already pays a per-packet
// cost for existing.
func (f *filterUDP) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if len(ms) == 0 || len(ms[0].Buffers) == 0 {
		return 0, nil
	}
	m := &ms[0]
	n, oobn, _, addr, err := f.ReadMsgUDP(m.Buffers[0], m.OOB)
	if err != nil {
		return 0, err
	}
	m.N = n
	m.NN = oobn
	m.Addr = addr
	return 1, nil
}
