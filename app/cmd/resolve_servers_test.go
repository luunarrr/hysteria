package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	stdHTTP "net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apernet/hysteria/extras/v2/pppbridge"
	"github.com/miekg/dns"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseDNSServerOverrideValidation(t *testing.T) {
	valid := []struct {
		spec       string
		wantScheme dnsTransportScheme
		wantHost   string
		wantPort   string
	}{
		{"", dnsSchemeSystem, "", ""},
		{"8.8.8.8", dnsSchemeUDP, "8.8.8.8", "53"},
		{"8.8.8.8:5353", dnsSchemeUDP, "8.8.8.8", "5353"},
		{"2001:4860:4860::8888", dnsSchemeUDP, "2001:4860:4860::8888", "53"},
		{"[2001:4860:4860::8888]", dnsSchemeUDP, "2001:4860:4860::8888", "53"},
		{"[2001:4860:4860::8888]:5353", dnsSchemeUDP, "2001:4860:4860::8888", "5353"},
		{"127.0.0.1:5335", dnsSchemeUDP, "127.0.0.1", "5335"},
		{"udp://1.1.1.1", dnsSchemeUDP, "1.1.1.1", "53"},
		{"udp://1.1.1.1:5300", dnsSchemeUDP, "1.1.1.1", "5300"},
		{"tcp://9.9.9.9", dnsSchemeTCP, "9.9.9.9", "53"},
		{"tcp://[2620:fe::fe]:53", dnsSchemeTCP, "2620:fe::fe", "53"},
		{"tls://1.1.1.1", dnsSchemeTLS, "1.1.1.1", "853"},
		{"tls://dns.quad9.net", dnsSchemeTLS, "dns.quad9.net", "853"},
		{"tls://dns.quad9.net:8853", dnsSchemeTLS, "dns.quad9.net", "8853"},
		{"https://1.1.1.1/dns-query", dnsSchemeHTTPS, "1.1.1.1", "443"},
		{"https://dns.google", dnsSchemeHTTPS, "dns.google", "443"},
		{"https://[2606:4700:4700::1111]:8443/custom", dnsSchemeHTTPS, "2606:4700:4700::1111", "8443"},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.spec, func(t *testing.T) {
			got, err := parseDNSServerOverride(tc.spec)
			require.NoError(t, err)
			assert.Equal(t, tc.wantScheme, got.Scheme)
			assert.Equal(t, tc.wantHost, got.Host)
			assert.Equal(t, tc.wantPort, got.Port)
		})
	}

	invalid := []string{
		"dns.google",
		"dns.google:53",
		"http://1.1.1.1/dns-query",
		"quic://1.1.1.1",
		"8.8.8.8:0",
		"8.8.8.8:70000",
		"8.8.8.8:abc",
		"udp://dns.google",
		"tcp://dns.google:53",
		"udp://1.1.1.1/path",
		"tls://1.1.1.1/path",
		"https://1.1.1.1/dns-query?foo=bar",
		"https://user:pass@1.1.1.1/dns-query",
		"8.8.8.8 1.1.1.1",
		"tls://0.0.0.0",
		"https://-bad.example.com",
	}
	for _, spec := range invalid {
		t.Run("invalid/"+spec, func(t *testing.T) {
			_, err := parseDNSServerOverride(spec)
			assert.Error(t, err, "spec %q must be rejected", spec)
		})
	}
}

func TestValidatePortHopRange(t *testing.T) {
	require.NoError(t, validatePortHopRange("20000-50000"))
	require.NoError(t, validatePortHopRange("443,8443"))
	require.Error(t, validatePortHopRange("443"))
	require.Error(t, validatePortHopRange("5000-5000"))
	require.Error(t, validatePortHopRange("invalid"))
}

func TestResolveCandidatesDoHWithCNAMEPortHopAndSinkholeFiltering(t *testing.T) {
	// Drive DoH over an in-memory RoundTripper so no real socket is opened.
	rt := roundTripFunc(func(req *stdHTTP.Request) (*stdHTTP.Response, error) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		var q dns.Msg
		if err := q.Unpack(body); err != nil {
			return nil, err
		}
		resp := new(dns.Msg)
		resp.SetReply(&q)
		if len(q.Question) == 1 {
			qn := q.Question[0]
			switch {
			case qn.Name == "pool.example.net.":
				resp.Answer = append(resp.Answer, &dns.CNAME{
					Hdr:    dns.RR_Header{Name: "pool.example.net.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
					Target: "nodes.example.net.",
				})
			case qn.Name == "nodes.example.net." && qn.Qtype == dns.TypeA:
				resp.Answer = append(resp.Answer,
					// Poisoned / sinkhole records must be discarded.
					&dns.A{Hdr: dns.RR_Header{Name: qn.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(0, 0, 0, 0)},
					&dns.A{Hdr: dns.RR_Header{Name: qn.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)},
					// Real records + duplicate.
					&dns.A{Hdr: dns.RR_Header{Name: qn.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(198, 51, 100, 11)},
					&dns.A{Hdr: dns.RR_Header{Name: qn.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(198, 51, 100, 10)},
					&dns.A{Hdr: dns.RR_Header{Name: qn.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(198, 51, 100, 10)},
				)
			case qn.Name == "nodes.example.net." && qn.Qtype == dns.TypeAAAA:
				resp.Answer = append(resp.Answer,
					&dns.AAAA{Hdr: dns.RR_Header{Name: qn.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("::1")},
					&dns.AAAA{Hdr: dns.RR_Header{Name: qn.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::10")},
				)
			}
		}
		packed, err := resp.Pack()
		if err != nil {
			return nil, err
		}
		return &stdHTTP.Response{
			StatusCode: stdHTTP.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(packed)),
			Header:     make(stdHTTP.Header),
		}, nil
	})

	env := discoveryEnv{
		runDir:  t.TempDir(),
		timeout: time.Second,
		httpClientFn: func(_ func(ctx context.Context, network, addr string) (net.Conn, error), _ string, timeout time.Duration) *stdHTTP.Client {
			return &stdHTTP.Client{Timeout: timeout, Transport: rt}
		},
	}

	cands, _, err := env.resolveCandidates(
		context.Background(),
		[]string{"pool.example.net:443", "203.0.113.99:8443"},
		"https://1.1.1.1/dns-query",
		"20000-50000",
	)
	require.NoError(t, err)
	require.Len(t, cands, 4)

	assert.Equal(t, "198.51.100.10:20000-50000", cands[0].DialAddr)
	assert.Equal(t, "pool.example.net", cands[0].Origin)

	assert.Equal(t, "198.51.100.11:20000-50000", cands[1].DialAddr)
	assert.Equal(t, "pool.example.net", cands[1].Origin)

	assert.Equal(t, "[2001:db8::10]:20000-50000", cands[2].DialAddr)
	assert.Equal(t, "pool.example.net", cands[2].Origin)

	assert.Equal(t, "203.0.113.99:20000-50000", cands[3].DialAddr)
	assert.Equal(t, "", cands[3].Origin)
}

type roundTripFunc func(*stdHTTP.Request) (*stdHTTP.Response, error)

func (f roundTripFunc) RoundTrip(req *stdHTTP.Request) (*stdHTTP.Response, error) {
	return f(req)
}

func TestResolveCandidatesDNSBindInterfaceFailsClosedWhenUnavailable(t *testing.T) {
	called := false
	env := discoveryEnv{
		runDir:           t.TempDir(),
		timeout:          time.Second,
		dnsBindInterface: "hy-wan",
		ifaceFamiliesFn: func(ifname string) (interfaceFamilies, error) {
			return interfaceFamilies{}, fmt.Errorf("interface %s is down", ifname)
		},
		rawDNSExchangeFn: func(_ context.Context, _, _, _, _ string, _ *dns.Msg) (*dns.Msg, error) {
			called = true
			return nil, fmt.Errorf("must not be called")
		},
	}

	_, _, err := env.resolveCandidates(context.Background(), []string{"pool.example.net"}, "", "")
	require.Error(t, err)
	assert.False(t, called, "must fail closed without issuing any DNS query")
}

func TestResolveCandidatesDNSBindInterfaceIPv6OnlyTunnelBindsStrictly(t *testing.T) {
	type callRec struct {
		proto   string
		addr    string
		bindDev string
		sni     string
		qname   string
		qtype   uint16
	}
	var calls []callRec

	env := discoveryEnv{
		runDir:           t.TempDir(),
		timeout:          time.Second,
		dnsBindInterface: "hy-hyena",
		tunnelDNS:        []string{"127.0.0.1", "10.0.0.53", "2001:db8:53::1"},
		ifaceFamiliesFn: func(ifname string) (interfaceFamilies, error) {
			require.Equal(t, "hy-hyena", ifname)
			// IPv6-only tunnel (e.g. CLAT split-routing).
			return interfaceFamilies{hasV4: false, hasV6: true}, nil
		},
		rawDNSExchangeFn: func(_ context.Context, proto, addr, bindDev, tlsSNI string, msg *dns.Msg) (*dns.Msg, error) {
			require.Len(t, msg.Question, 1)
			calls = append(calls, callRec{
				proto:   proto,
				addr:    addr,
				bindDev: bindDev,
				sni:     tlsSNI,
				qname:   msg.Question[0].Name,
				qtype:   msg.Question[0].Qtype,
			})
			resp := new(dns.Msg)
			resp.SetReply(msg)
			if msg.Question[0].Qtype == dns.TypeA {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(198, 51, 100, 42),
				})
			}
			return resp, nil
		},
	}

	// Even when --dns-server is an IPv4 literal or loopback, an IPv6-only
	// tunnel must never query IPv4/loopback/WAN and must use the IPv6 tunnel DNS
	// strictly bound to hy-hyena, while still discovering IPv4 A records for WAN.
	for _, override := range []string{"", "127.0.0.1:53", "1.1.1.1"} {
		calls = nil
		cands, _, err := env.resolveCandidates(context.Background(), []string{"pool.example.net:443"}, override, "")
		require.NoError(t, err, "override=%q", override)
		require.Len(t, cands, 1)
		assert.Equal(t, "198.51.100.42:443", cands[0].DialAddr)
		require.NotEmpty(t, calls)
		for _, c := range calls {
			assert.Equal(t, "hy-hyena", c.bindDev, "every DNS query must bind to tunnel interface")
			assert.Equal(t, "[2001:db8:53::1]:53", c.addr, "must prefer family-matched tunnel DNS over IPv4/loopback")
		}
	}
}

func TestResolveCandidatesDNSBindInterfaceResolvesDoTHostInsideTunnel(t *testing.T) {
	type callRec struct {
		proto   string
		addr    string
		bindDev string
		sni     string
		qname   string
	}
	var calls []callRec

	env := discoveryEnv{
		runDir:           t.TempDir(),
		timeout:          time.Second,
		dnsBindInterface: "hy-wan",
		ifaceFamiliesFn: func(string) (interfaceFamilies, error) {
			return interfaceFamilies{hasV4: true, hasV6: false}, nil
		},
		rawDNSExchangeFn: func(_ context.Context, proto, addr, bindDev, tlsSNI string, msg *dns.Msg) (*dns.Msg, error) {
			require.Len(t, msg.Question, 1)
			q := msg.Question[0]
			calls = append(calls, callRec{proto: proto, addr: addr, bindDev: bindDev, sni: tlsSNI, qname: q.Name})
			resp := new(dns.Msg)
			resp.SetReply(msg)
			switch {
			case q.Name == "dns.quad9.net." && q.Qtype == dns.TypeA:
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(9, 9, 9, 9),
				})
			case q.Name == "pool.example.net." && q.Qtype == dns.TypeA:
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(203, 0, 113, 7),
				})
			}
			return resp, nil
		},
	}

	cands, _, err := env.resolveCandidates(context.Background(), []string{"pool.example.net"}, "tls://dns.quad9.net", "")
	require.NoError(t, err)
	require.Len(t, cands, 1)
	assert.Equal(t, "203.0.113.7:443", cands[0].DialAddr)

	sawBootstrap := false
	sawDoT := false
	for _, c := range calls {
		assert.Equal(t, "hy-wan", c.bindDev, "every query must be bound to hy-wan")
		if c.proto == "udp" && c.qname == "dns.quad9.net." {
			sawBootstrap = true
			assert.Equal(t, "1.1.1.1:53", c.addr)
		}
		if c.proto == "tcp-tls" && c.qname == "pool.example.net." {
			sawDoT = true
			assert.Equal(t, "9.9.9.9:853", c.addr)
			assert.Equal(t, "dns.quad9.net", c.sni)
		}
	}
	assert.True(t, sawBootstrap, "DoT hostname must be resolved inside tunnel")
	assert.True(t, sawDoT, "DoT query must use resolved IP over tcp-tls bound to tunnel")
}

func TestRankCandidatesRequireReachableDropsAllUnreachable(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "client.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte("server: 127.0.0.1:1\nauth: test\n"), 0o600))
	v := viper.New()
	v.SetConfigFile(cfgPath)

	// Unreachable loopback port (port 1 fails immediately on connect/probe).
	cands := []resolvedServerCandidate{
		{IP: net.IPv4(127, 0, 0, 1), PortSpec: "1", DialAddr: "127.0.0.1:1"},
	}

	gotFailOpen := rankCandidatesByQUICProbe(v, cands, underlayInfo{}, 80*time.Millisecond, false, 0)
	assert.Len(t, gotFailOpen, 1, "without requireReachable, fail-open keeps candidates")

	gotStrict := rankCandidatesByQUICProbe(v, cands, underlayInfo{}, 80*time.Millisecond, true, 0)
	assert.Empty(t, gotStrict, "with requireReachable, unreachable candidates must return empty")

	// When UDP QUIC fails (e.g. during a UDP cut) but --tcp-probe reaches a
	// Fake-TCP listener, strict reachability succeeds.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	tcpPort := ln.Addr().(*net.TCPAddr).Port
	gotTCP := rankCandidatesByQUICProbe(v, cands, underlayInfo{}, 200*time.Millisecond, true, tcpPort)
	require.Len(t, gotTCP, 1, "TCP probe must mark candidate reachable even when UDP fails")
	assert.Equal(t, "127.0.0.1:1", gotTCP[0].DialAddr)
}

func TestPPPBundleWatchdogEvictsCollapsedLinkOnlyWhenHealthySiblingExists(t *testing.T) {
	dir := t.TempDir()
	selfBytes := filepath.Join(dir, "hysteria-wan-2.bytes")
	sibBytes := filepath.Join(dir, "hysteria-wan-1.bytes")
	sibState := filepath.Join(dir, "hysteria-wan-1.state")

	require.NoError(t, os.WriteFile(selfBytes, []byte("pid=222\nrx=0\nrxpkts=0\n"), 0o600))
	require.NoError(t, os.WriteFile(sibState, []byte("state=up\n"), 0o600))

	writeSib := func(rxBytes, rxPkts uint64) {
		body := fmt.Sprintf("pid=111\nrx=%d\ntx=0\nrxpkts=%d\ntxpkts=0\n", rxBytes, rxPkts)
		require.NoError(t, os.WriteFile(sibBytes, []byte(body), 0o600))
	}

	// Subcase 1: No sibling is carrying significant download traffic -> NEVER evict.
	t.Run("never evicts without a healthy active sibling", func(t *testing.T) {
		writeSib(100, 2)
		counters := new(pppbridge.Counters)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		w := &pppBundleWatchdog{
			selfBytesPath: selfBytes,
			counters:      counters,
			cancel:        cancel,
			grace:         5 * time.Millisecond,
			interval:      10 * time.Millisecond,
			needStreak:    3,
			minSibPkts:    50,
			minSibBytes:   65536,
			minShare:      0.08,
			aliveFn:       func(int) bool { return true },
			stopCh:        make(chan struct{}),
			doneCh:        make(chan struct{}),
		}
		w.start()
		time.Sleep(60 * time.Millisecond)
		w.stop()
		assert.NoError(t, ctx.Err())
		assert.Nil(t, w.Err())
	})

	// Subcase 2: Healthy sibling is receiving >= 50 pkts/s and >= 64 KB/s while
	// this link's download counter stands still -> evict with ReasonLinkDegraded.
	t.Run("evicts when healthy sibling stripes fast and self stalls", func(t *testing.T) {
		var sibRx, sibPkts uint64 = 1000, 10
		writeSib(sibRx, sibPkts)

		counters := new(pppbridge.Counters)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		w := &pppBundleWatchdog{
			selfBytesPath: selfBytes,
			counters:      counters,
			cancel:        cancel,
			grace:         5 * time.Millisecond,
			interval:      15 * time.Millisecond,
			needStreak:    3,
			minSibPkts:    50,
			minSibBytes:   65536,
			minShare:      0.08,
			aliveFn:       func(int) bool { return true },
			stopCh:        make(chan struct{}),
			doneCh:        make(chan struct{}),
		}
		w.start()

		// Feed sibling updates every 15ms (+200 pkts, +200 KB per tick >> threshold)
		// while leaving self counters at 0.
		donePump := make(chan struct{})
		go func() {
			defer close(donePump)
			tk := time.NewTicker(12 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tk.C:
					sibRx += 200_000
					sibPkts += 200
					body := fmt.Sprintf("pid=111\nrx=%d\ntx=0\nrxpkts=%d\ntxpkts=0\n", sibRx, sibPkts)
					_ = os.WriteFile(sibBytes, []byte(body), 0o600)
				}
			}
		}()

		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("watchdog did not evict stalled asymmetric link")
		}
		<-donePump
		w.stop()

		var lde *pppbridge.LinkDownError
		require.ErrorAs(t, w.Err(), &lde)
		assert.Equal(t, pppbridge.ReasonLinkDegraded, lde.Reason.Code)
	})
}
