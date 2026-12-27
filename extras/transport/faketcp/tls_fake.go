package faketcp

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"
)

const (
	tlsContentTypeCCS       uint8 = 0x14
	tlsContentTypeHandshake uint8 = 0x16
	tlsContentTypeAppData   uint8 = 0x17

	tlsHandshakeClientHello uint8 = 0x01
	tlsHandshakeServerHello uint8 = 0x02

	tlsClientFinishedLen = 53 // 4B Handshake hdr + 32B SHA-256 verify_data + 1B inner type + 16B GCM tag
	tlsAuthBucketSeconds = 30
)

// buildClientHello constructs a realistic TLS 1.3 ClientHello record carrying sni
// and a genuine Curve25519 key_share point. When len(psk) > 0, Random[24:32] embeds
// an 8-byte time-bucketed HMAC authenticating the client to the server so active TCP
// probers never elicit a fake ServerHello.
func buildClientHello(sni string, psk []byte, now time.Time) ([]byte, error) {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	if len(psk) > 0 {
		bucket := now.Unix() / tlsAuthBucketSeconds
		mac := computeClientHelloMAC(psk, random[:24], bucket, sni)
		copy(random[24:32], mac[:])
	}

	var sessionID [32]byte
	if _, err := rand.Read(sessionID[:]); err != nil {
		return nil, err
	}

	pubKey, err := generateX25519PublicKey()
	if err != nil {
		return nil, err
	}

	// Build extensions
	var exts []byte
	if sni != "" {
		// server_name (0x0000)
		sniBytes := []byte(sni)
		nameEntryLen := 1 + 2 + len(sniBytes)
		extLen := 2 + nameEntryLen
		exts = appendUint16(exts, 0x0000)
		exts = appendUint16(exts, uint16(extLen))
		exts = appendUint16(exts, uint16(nameEntryLen))
		exts = append(exts, 0x00) // host_name
		exts = appendUint16(exts, uint16(len(sniBytes)))
		exts = append(exts, sniBytes...)
	}
	// extended_master_secret (0x0017)
	exts = append(exts, 0x00, 0x17, 0x00, 0x00)
	// renegotiation_info (0xff01)
	exts = append(exts, 0xff, 0x01, 0x00, 0x01, 0x00)
	// supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
	exts = append(exts, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17)
	// ec_point_formats (0x000b): uncompressed
	exts = append(exts, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00)
	// application_layer_protocol_negotiation (0x0010): "h2", "http/1.1"
	exts = append(exts,
		0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c,
		0x02, 'h', '2',
		0x08, 'h', 't', 't', 'p', '/', '1', '.', '1',
	)
	// signature_algorithms (0x000d)
	exts = append(exts,
		0x00, 0x0d, 0x00, 0x08, 0x00, 0x06,
		0x04, 0x03, // ecdsa_secp256r1_sha256
		0x08, 0x04, // rsa_pss_rsae_sha256
		0x08, 0x07, // ed25519
	)
	// psk_key_exchange_modes (0x002d): psk_dhe_ke (0x01)
	exts = append(exts, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01)
	// supported_versions (0x002b): TLS 1.3 (0x0304)
	exts = append(exts, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04)
	// key_share (0x0033): x25519 (0x001d, 32 bytes)
	exts = appendUint16(exts, 0x0033)
	exts = appendUint16(exts, 2+2+2+uint16(len(pubKey)))
	exts = appendUint16(exts, 2+2+uint16(len(pubKey)))
	exts = appendUint16(exts, 0x001d)
	exts = appendUint16(exts, uint16(len(pubKey)))
	exts = append(exts, pubKey...)

	// Assemble ClientHello body
	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version TLS 1.2
	body = append(body, random[:]...)
	body = append(body, 32)
	body = append(body, sessionID[:]...)
	// Cipher suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
	body = append(body, 0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
	body = append(body, 0x01, 0x00) // legacy_compression_methods
	body = appendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	hsLen := 4 + len(body)
	rec := make([]byte, 5+hsLen)
	rec[0] = tlsContentTypeHandshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(hsLen))
	rec[5] = tlsHandshakeClientHello
	rec[6] = byte(len(body) >> 16)
	rec[7] = byte(len(body) >> 8)
	rec[8] = byte(len(body))
	copy(rec[9:], body)
	return rec, nil
}

type parsedClientHello struct {
	Random    [32]byte
	SessionID []byte
	SNI       string
}

func parseClientHello(rec []byte) (parsedClientHello, bool) {
	if len(rec) < 5+4+2+32+1 {
		return parsedClientHello{}, false
	}
	if rec[0] != tlsContentTypeHandshake || rec[1] != 0x03 || (rec[2] != 0x01 && rec[2] != 0x03) {
		return parsedClientHello{}, false
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	if recLen+5 != len(rec) || recLen < 4 {
		return parsedClientHello{}, false
	}
	hs := rec[5:]
	if hs[0] != tlsHandshakeClientHello {
		return parsedClientHello{}, false
	}
	bodyLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if bodyLen+4 != len(hs) || bodyLen < 2+32+1 {
		return parsedClientHello{}, false
	}
	b := hs[4:]
	if b[0] != 0x03 || b[1] != 0x03 {
		return parsedClientHello{}, false
	}
	var out parsedClientHello
	copy(out.Random[:], b[2:34])
	b = b[34:]

	sidLen := int(b[0])
	if sidLen > 32 || 1+sidLen+2 > len(b) {
		return parsedClientHello{}, false
	}
	out.SessionID = append([]byte(nil), b[1:1+sidLen]...)
	b = b[1+sidLen:]

	csLen := int(binary.BigEndian.Uint16(b[0:2]))
	if csLen < 2 || csLen%2 != 0 || 2+csLen+1 > len(b) {
		return parsedClientHello{}, false
	}
	b = b[2+csLen:]

	compLen := int(b[0])
	if compLen < 1 || 1+compLen > len(b) {
		return parsedClientHello{}, false
	}
	b = b[1+compLen:]
	if len(b) == 0 {
		return out, true
	}
	if len(b) < 2 {
		return parsedClientHello{}, false
	}
	extsLen := int(binary.BigEndian.Uint16(b[0:2]))
	if 2+extsLen != len(b) {
		return parsedClientHello{}, false
	}
	b = b[2:]
	for len(b) >= 4 {
		extType := binary.BigEndian.Uint16(b[0:2])
		extLen := int(binary.BigEndian.Uint16(b[2:4]))
		if 4+extLen > len(b) {
			return parsedClientHello{}, false
		}
		extData := b[4 : 4+extLen]
		b = b[4+extLen:]
		if extType == 0x0000 && len(extData) >= 5 {
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			if 2+listLen == len(extData) && extData[2] == 0x00 {
				nameLen := int(binary.BigEndian.Uint16(extData[3:5]))
				if 5+nameLen <= len(extData) {
					out.SNI = string(extData[5 : 5+nameLen])
				}
			}
		}
	}
	if len(b) != 0 {
		return parsedClientHello{}, false
	}
	return out, true
}

func verifyClientHelloAuth(ch parsedClientHello, secrets [][]byte, now time.Time) bool {
	if len(secrets) == 0 {
		return true
	}
	nowBucket := now.Unix() / tlsAuthBucketSeconds
	for _, psk := range secrets {
		if len(psk) == 0 {
			continue
		}
		for delta := int64(-1); delta <= 1; delta++ {
			mac := computeClientHelloMAC(psk, ch.Random[:24], nowBucket+delta, ch.SNI)
			if hmac.Equal(mac[:], ch.Random[24:32]) {
				return true
			}
		}
	}
	return false
}

func computeClientHelloMAC(psk, nonce24 []byte, bucket int64, sni string) [8]byte {
	h := hmac.New(sha256.New, psk)
	_, _ = h.Write(nonce24)
	var bBuf [8]byte
	binary.BigEndian.PutUint64(bBuf[:], uint64(bucket))
	_, _ = h.Write(bBuf[:])
	_, _ = h.Write([]byte(sni))
	sum := h.Sum(nil)
	var out [8]byte
	copy(out[:], sum[:8])
	return out
}

// buildServerHelloFlight constructs [ServerHello][ChangeCipherSpec][EncryptedHandshakeFlight].
func buildServerHelloFlight(sessionID []byte) ([]byte, error) {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	// Ensure the last byte never matches RFC 8446's TLS 1.2/1.1 downgrade sentinel (0x01 / 0x00).
	random[31] |= 0x02

	pubKey, err := generateX25519PublicKey()
	if err != nil {
		return nil, err
	}

	var exts []byte
	// supported_versions (0x002b): 0x0304
	exts = append(exts, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
	// key_share (0x0033): x25519 (0x001d, 32 bytes)
	exts = appendUint16(exts, 0x0033)
	exts = appendUint16(exts, 2+2+uint16(len(pubKey)))
	exts = appendUint16(exts, 0x001d)
	exts = appendUint16(exts, uint16(len(pubKey)))
	exts = append(exts, pubKey...)

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, random[:]...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x00)       // compression method null
	body = appendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	hsLen := 4 + len(body)
	// Encrypted server flight mimics EncryptedExtensions + Cert + CertVerify + Finished (~260-320B).
	var jitter [1]byte
	_, _ = rand.Read(jitter[:])
	encLen := 256 + int(jitter[0]&0x3f)
	encPayload := make([]byte, encLen)
	if _, err := rand.Read(encPayload); err != nil {
		return nil, err
	}

	out := make([]byte, 0, (5+hsLen)+6+(5+encLen))
	// 1. ServerHello record
	out = append(out, tlsContentTypeHandshake, 0x03, 0x03, byte(hsLen>>8), byte(hsLen))
	out = append(out, tlsHandshakeServerHello, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	out = append(out, body...)
	// 2. ChangeCipherSpec record
	out = append(out, tlsContentTypeCCS, 0x03, 0x03, 0x00, 0x01, 0x01)
	// 3. Encrypted handshake flight (ApplicationData record)
	out = append(out, tlsContentTypeAppData, 0x03, 0x03, byte(encLen>>8), byte(encLen))
	out = append(out, encPayload...)
	return out, nil
}

func isServerHelloFlight(buf []byte) bool {
	if len(buf) < 5+4+2+32+1 {
		return false
	}
	if buf[0] != tlsContentTypeHandshake || buf[1] != 0x03 || buf[2] != 0x03 {
		return false
	}
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	if 5+recLen > len(buf) || recLen < 4 {
		return false
	}
	return buf[5] == tlsHandshakeServerHello
}

// buildClientFinishedFlight returns [ChangeCipherSpec (6B)][ClientFinished (5+53 = 58B)].
func buildClientFinishedFlight() ([]byte, error) {
	out := make([]byte, 6+5+tlsClientFinishedLen)
	copy(out[0:6], []byte{tlsContentTypeCCS, 0x03, 0x03, 0x00, 0x01, 0x01})
	out[6] = tlsContentTypeAppData
	out[7] = 0x03
	out[8] = 0x03
	binary.BigEndian.PutUint16(out[9:11], tlsClientFinishedLen)
	if _, err := rand.Read(out[11:]); err != nil {
		return nil, err
	}
	return out, nil
}

// frameTLSRecord wraps payload as a single TLS 1.3 ApplicationData record:
// [0x17, 0x03, 0x03, len_hi, len_lo][payload].
func frameTLSRecord(dst, payload []byte) (int, error) {
	if len(payload) < MinPayloadSize {
		return 0, ErrPayloadTooSmall
	}
	if len(payload) > MaxPayloadSize {
		return 0, ErrPayloadTooLarge
	}
	dst[0] = tlsContentTypeAppData
	dst[1] = 0x03
	dst[2] = 0x03
	binary.BigEndian.PutUint16(dst[3:5], uint16(len(payload)))
	copy(dst[5:], payload)
	return 5 + len(payload), nil
}

// unframeTLSRecords extracts QUIC datagrams from one or more TLS 1.3 records in buf.
// It skips ChangeCipherSpec records and, when immediately following CCS before client
// finished has been seen, the 53-byte fake ClientFinished record so synthetic handshake
// padding never reaches camouflage or quic-go.
func unframeTLSRecords(buf []byte, skipClientFinished *bool, emit func(pkt []byte)) bool {
	if len(buf) < TLSRecordHeaderLen {
		return false
	}
	parsedAny := false
	justSawCCS := false
	for len(buf) >= TLSRecordHeaderLen {
		ct := buf[0]
		if buf[1] != 0x03 || buf[2] != 0x03 {
			return parsedAny
		}
		recLen := int(binary.BigEndian.Uint16(buf[3:5]))
		if TLSRecordHeaderLen+recLen > len(buf) {
			return parsedAny
		}
		recBody := buf[5 : 5+recLen]
		buf = buf[5+recLen:]

		switch ct {
		case tlsContentTypeCCS:
			if recLen != 1 || recBody[0] != 0x01 {
				return parsedAny
			}
			justSawCCS = true
			parsedAny = true
		case tlsContentTypeAppData:
			if justSawCCS && skipClientFinished != nil && !*skipClientFinished && recLen == tlsClientFinishedLen {
				*skipClientFinished = true
				justSawCCS = false
				parsedAny = true
				continue
			}
			justSawCCS = false
			if recLen < MinPayloadSize || recLen > MaxPayloadSize {
				return parsedAny
			}
			emit(recBody)
			parsedAny = true
		default:
			return parsedAny
		}
	}
	return parsedAny
}

func generateX25519PublicKey() ([]byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return priv.PublicKey().Bytes(), nil
}

func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

// helloReplayTracker rejects captured ClientHello replays from third-party addresses
// while allowing legitimate same-peer retransmissions when ServerHello was lost.
type helloReplayTracker struct {
	mu     sync.Mutex
	bucket int64
	curr   map[[32]byte]string
	prev   map[[32]byte]string
}

func (r *helloReplayTracker) checkAndRecord(random [32]byte, peerKey string, now time.Time) bool {
	b := now.Unix() / tlsAuthBucketSeconds
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.curr == nil || b > r.bucket+1 || b < r.bucket {
		r.curr = make(map[[32]byte]string)
		r.prev = nil
		r.bucket = b
	} else if b == r.bucket+1 {
		r.prev = r.curr
		r.curr = make(map[[32]byte]string)
		r.bucket = b
	}
	if owner, ok := r.curr[random]; ok {
		return owner == peerKey
	}
	if r.prev != nil {
		if owner, ok := r.prev[random]; ok {
			return owner == peerKey
		}
	}
	r.curr[random] = peerKey
	return true
}
