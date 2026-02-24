package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	stdHTTP "net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/apernet/hysteria/app/v2/internal/sockopts"
	"github.com/apernet/hysteria/core/v2/client"
	extrasUtils "github.com/apernet/hysteria/extras/v2/utils"
)

const (
	defaultResolveMaxServers   = 16
	defaultResolveDNSTimeout   = 3 * time.Second
	defaultResolveProbeTimeout = 2500 * time.Millisecond
	maxResolveCNAMEDepth       = 8
	defaultResolvConfPath      = "/etc/resolv.conf"
)

var (
	resolveDNSServerFlag        string
	resolveDNSBindInterfaceFlag string
	resolveTunnelDNSFlag        string
	resolveValidateDNSFlag      bool
	resolvePortHopFlag          string
	resolveMaxFlag              int
	resolveProbeFlag            bool
	resolveTCPProbePortFlag     int
	resolveRequireReachableFlag bool
	resolveProbeTimeoutFlag     time.Duration
	resolveDNSTimeoutFlag       time.Duration
)

var resolveServersCmd = &cobra.Command{
	Use:   "resolve-servers [server...]",
	Short: "Resolve and rank candidate server endpoints for PPP service discovery",
	RunE:  runResolveServersCmd,
}

func init() {
	resolveServersCmd.Flags().StringVar(&resolveDNSServerFlag, "dns-server", "", "service discovery DNS server override (IP, IP:port, udp://, tcp://, tls://, https://)")
	resolveServersCmd.Flags().StringVar(&resolveDNSBindInterfaceFlag, "dns-bind-interface", "", "bind service discovery DNS queries strictly to this network interface (e.g. tunnel PPP device); fails closed and never falls back to WAN")
	resolveServersCmd.Flags().StringVar(&resolveTunnelDNSFlag, "tunnel-dns", "", "optional comma-separated DNS server IPs reachable inside --dns-bind-interface")
	resolveServersCmd.Flags().BoolVar(&resolveValidateDNSFlag, "validate-dns", false, "validate --dns-server syntax and exit")
	resolveServersCmd.Flags().StringVar(&resolvePortHopFlag, "port-hop", "", "port hop range applied uniformly to every server")
	resolveServersCmd.Flags().IntVar(&resolveMaxFlag, "max", defaultResolveMaxServers, "maximum number of candidate servers to output")
	resolveServersCmd.Flags().BoolVar(&resolveProbeFlag, "probe", false, "probe and sort candidates by QUIC handshake reachability and RTT")
	resolveServersCmd.Flags().IntVar(&resolveTCPProbePortFlag, "tcp-probe", 0, "optional TCP port to also probe (zero-payload connect) alongside --probe, e.g. for Fake-TCP dual-transport")
	resolveServersCmd.Flags().BoolVar(&resolveRequireReachableFlag, "require-reachable", false, "with --probe, fail if no candidate succeeds the QUIC reachability probe")
	resolveServersCmd.Flags().DurationVar(&resolveProbeTimeoutFlag, "probe-timeout", defaultResolveProbeTimeout, "per-candidate QUIC probe timeout")
	resolveServersCmd.Flags().DurationVar(&resolveDNSTimeoutFlag, "dns-timeout", defaultResolveDNSTimeout, "per-query DNS timeout")
	rootCmd.AddCommand(resolveServersCmd)
}

type dnsTransportScheme string

const (
	dnsSchemeSystem dnsTransportScheme = "system"
	dnsSchemeUDP    dnsTransportScheme = "udp"
	dnsSchemeTCP    dnsTransportScheme = "tcp"
	dnsSchemeTLS    dnsTransportScheme = "tls"
	dnsSchemeHTTPS  dnsTransportScheme = "https"
)

type parsedDNSServer struct {
	Scheme     dnsTransportScheme
	Host       string
	Port       string
	ServerName string
	HTTPSURL   string
}

func (p parsedDNSServer) hostPort() string {
	return net.JoinHostPort(p.Host, p.Port)
}

// parseDNSServerOverride validates and normalizes a service-discovery DNS
// server override specification. An empty specification selects system
// /etc/resolv.conf resolution.
func parseDNSServerOverride(raw string) (parsedDNSServer, error) {
	spec := strings.TrimSpace(raw)
	if spec == "" {
		return parsedDNSServer{Scheme: dnsSchemeSystem}, nil
	}
	if strings.ContainsAny(spec, " \t\r\n") {
		return parsedDNSServer{}, errors.New("dns server must not contain whitespace")
	}

	if strings.Contains(spec, "://") {
		u, err := url.Parse(spec)
		if err != nil {
			return parsedDNSServer{}, fmt.Errorf("invalid dns server URL: %w", err)
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return parsedDNSServer{}, errors.New("dns server URL must not contain credentials, query, or fragment")
		}
		scheme := strings.ToLower(u.Scheme)
		host, port, err := splitDNSHostPort(u.Host)
		if err != nil {
			return parsedDNSServer{}, err
		}
		switch scheme {
		case "udp":
			if u.Path != "" && u.Path != "/" {
				return parsedDNSServer{}, errors.New("udp dns server must not carry a path")
			}
			if net.ParseIP(host) == nil {
				return parsedDNSServer{}, errors.New("udp dns server host must be an IP literal")
			}
			if port == "" {
				port = "53"
			}
			return parsedDNSServer{Scheme: dnsSchemeUDP, Host: host, Port: port}, nil
		case "tcp":
			if u.Path != "" && u.Path != "/" {
				return parsedDNSServer{}, errors.New("tcp dns server must not carry a path")
			}
			if net.ParseIP(host) == nil {
				return parsedDNSServer{}, errors.New("tcp dns server host must be an IP literal")
			}
			if port == "" {
				port = "53"
			}
			return parsedDNSServer{Scheme: dnsSchemeTCP, Host: host, Port: port}, nil
		case "tls":
			if u.Path != "" && u.Path != "/" {
				return parsedDNSServer{}, errors.New("tls dns server must not carry a path")
			}
			if !isValidDNSHostOrIP(host) {
				return parsedDNSServer{}, errors.New("invalid tls dns server host")
			}
			if port == "" {
				port = "853"
			}
			return parsedDNSServer{
				Scheme:     dnsSchemeTLS,
				Host:       host,
				Port:       port,
				ServerName: host,
			}, nil
		case "https":
			if !isValidDNSHostOrIP(host) {
				return parsedDNSServer{}, errors.New("invalid https dns server host")
			}
			if port == "" {
				port = "443"
			}
			path := u.Path
			if path == "" || path == "/" {
				path = "/dns-query"
			}
			cleanURL := (&url.URL{
				Scheme: "https",
				Host:   net.JoinHostPort(host, port),
				Path:   path,
			}).String()
			return parsedDNSServer{
				Scheme:     dnsSchemeHTTPS,
				Host:       host,
				Port:       port,
				ServerName: host,
				HTTPSURL:   cleanURL,
			}, nil
		default:
			return parsedDNSServer{}, fmt.Errorf("unsupported dns server scheme %q", u.Scheme)
		}
	}

	// Bare IP, bracketed IPv6, IPv4:port, or [IPv6]:port.
	host, port, err := splitDNSHostPort(spec)
	if err != nil {
		return parsedDNSServer{}, err
	}
	if net.ParseIP(host) == nil {
		return parsedDNSServer{}, errors.New("bare dns server must be an IP address (use tls:// or https:// for domain names)")
	}
	if port == "" {
		port = "53"
	}
	return parsedDNSServer{
		Scheme: dnsSchemeUDP,
		Host:   host,
		Port:   port,
	}, nil
}

func splitDNSHostPort(hostPort string) (host, port string, err error) {
	if hostPort == "" {
		return "", "", errors.New("missing dns server host")
	}
	if ip := net.ParseIP(hostPort); ip != nil {
		return ip.String(), "", nil
	}
	if strings.HasPrefix(hostPort, "[") && strings.HasSuffix(hostPort, "]") {
		inner := hostPort[1 : len(hostPort)-1]
		ip := net.ParseIP(inner)
		if ip == nil {
			return "", "", errors.New("invalid bracketed IPv6 address")
		}
		return ip.String(), "", nil
	}
	if h, p, serr := net.SplitHostPort(hostPort); serr == nil {
		if h == "" {
			return "", "", errors.New("missing dns server host")
		}
		if p == "" {
			return "", "", errors.New("missing dns server port")
		}
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 {
			return "", "", fmt.Errorf("invalid dns server port %q", p)
		}
		return h, strconv.Itoa(n), nil
	}
	if strings.Contains(hostPort, ":") || strings.ContainsAny(hostPort, "[]") {
		return "", "", fmt.Errorf("invalid dns server address %q", hostPort)
	}
	return hostPort, "", nil
}

func isValidDNSHostOrIP(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsUnspecified() && !ip.IsMulticast()
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	h := strings.TrimSuffix(host, ".")
	if h == "" {
		return false
	}
	labels := strings.Split(h, ".")
	allNumeric := true
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isDigit := c >= '0' && c <= '9'
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			if !isDigit {
				allNumeric = false
			}
			if !isDigit && !isAlpha && c != '-' {
				return false
			}
		}
	}
	return !allNumeric
}

func validatePortHopRange(spec string) error {
	pu := extrasUtils.ParsePortUnion(spec)
	if pu == nil {
		return fmt.Errorf("invalid port hop range %q", spec)
	}
	total := 0
	for _, r := range pu {
		total += int(r.End) - int(r.Start) + 1
	}
	if total < 2 {
		return fmt.Errorf("port hop range %q must span at least 2 ports", spec)
	}
	return nil
}

type resolvedServerCandidate struct {
	IP       net.IP
	PortSpec string
	DialAddr string
	Origin   string
}

type interfaceFamilies struct {
	hasV4 bool
	hasV6 bool
}

func (f interfaceFamilies) allowsIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.To4() != nil {
		return f.hasV4
	}
	return f.hasV6
}

func detectInterfaceFamilies(ifname string) (interfaceFamilies, error) {
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return interfaceFamilies{}, fmt.Errorf("lookup dns bind interface %q: %w", ifname, err)
	}
	if iface.Flags&net.FlagUp == 0 {
		return interfaceFamilies{}, fmt.Errorf("dns bind interface %q is not up", ifname)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return interfaceFamilies{}, fmt.Errorf("list addresses of dns bind interface %q: %w", ifname, err)
	}
	isPPP := iface.Flags&net.FlagPointToPoint != 0
	var fam interfaceFamilies
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if ip.To4() != nil {
			if !ip.IsLinkLocalUnicast() {
				fam.hasV4 = true
			}
		} else if !ip.IsLinkLocalUnicast() || isPPP {
			// Unnumbered IPV6CP PPP interfaces carry only a link-local address
			// (fe80::) on the ppp netdev while routing global IPv6 traffic out
			// of it; PPP with noipv6 carries no IPv6 address at all.
			fam.hasV6 = true
		}
	}
	if !fam.hasV4 && !fam.hasV6 {
		return interfaceFamilies{}, fmt.Errorf("dns bind interface %q has no usable IPv4 or IPv6 address", ifname)
	}
	return fam, nil
}

func parseTunnelDNSList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	var out []string
	for _, f := range fields {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

type discoveryEnv struct {
	resolvConfPath   string
	runDir           string
	timeout          time.Duration
	dnsBindInterface string
	tunnelDNS        []string
	ifaceFamiliesFn  func(ifname string) (interfaceFamilies, error)
	httpClientFn     func(dialCtx func(ctx context.Context, network, addr string) (net.Conn, error), serverName string, timeout time.Duration) *stdHTTP.Client
	rawDNSExchangeFn func(ctx context.Context, netProto, addr, bindDev, tlsServerName string, msg *dns.Msg) (*dns.Msg, error)
}

func defaultDiscoveryEnv(timeout time.Duration) discoveryEnv {
	if timeout <= 0 {
		timeout = defaultResolveDNSTimeout
	}
	return discoveryEnv{
		resolvConfPath:   defaultResolvConfPath,
		runDir:           "/var/run",
		timeout:          timeout,
		dnsBindInterface: strings.TrimSpace(resolveDNSBindInterfaceFlag),
		tunnelDNS:        parseTunnelDNSList(resolveTunnelDNSFlag),
	}
}

func (e discoveryEnv) interfaceFamilies(ifname string) (interfaceFamilies, error) {
	if e.ifaceFamiliesFn != nil {
		return e.ifaceFamiliesFn(ifname)
	}
	return detectInterfaceFamilies(ifname)
}

func (e discoveryEnv) tunnelFallbackServers(fam interfaceFamilies) []parsedDNSServer {
	seen := make(map[string]struct{})
	var out []parsedDNSServer
	add := func(ip net.IP, port string) {
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			return
		}
		if !fam.allowsIP(ip) {
			return
		}
		if port == "" {
			port = "53"
		}
		host := canonicalIPKey(ip)
		key := host + "|" + port
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, parsedDNSServer{
			Scheme: dnsSchemeUDP,
			Host:   host,
			Port:   port,
		})
	}

	for _, raw := range e.tunnelDNS {
		host, port, err := splitDNSHostPort(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			add(ip, port)
		}
	}
	if fam.hasV4 {
		add(net.IPv4(1, 1, 1, 1), "53")
		add(net.IPv4(8, 8, 8, 8), "53")
	}
	if fam.hasV6 {
		add(net.ParseIP("2606:4700:4700::1111"), "53")
		add(net.ParseIP("2001:4860:4860::8888"), "53")
	}
	return out
}

func (e discoveryEnv) resolveTunnelServerHost(ctx context.Context, host string, fam interfaceFamilies) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsLoopback() && fam.allowsIP(ip) {
			return []net.IP{ip}, nil
		}
		return nil, fmt.Errorf("dns server IP %s is not usable on interface %s", host, e.dnsBindInterface)
	}
	fallbacks := e.tunnelFallbackServers(fam)
	if len(fallbacks) == 0 {
		return nil, fmt.Errorf("no tunnel fallback DNS servers available for interface %s", e.dnsBindInterface)
	}
	var ips []net.IP
	var lastErr error
	qtypes := make([]uint16, 0, 2)
	if fam.hasV4 {
		qtypes = append(qtypes, dns.TypeA)
	}
	if fam.hasV6 {
		qtypes = append(qtypes, dns.TypeAAAA)
	}
	for _, qt := range qtypes {
		for _, fb := range fallbacks {
			res, err := e.lookupHostQType(ctx, fb, underlayInfo{}, fam, host, qt)
			if err == nil && len(res) > 0 {
				ips = append(ips, res...)
				break
			}
			if err != nil {
				lastErr = err
			}
		}
	}
	if len(ips) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("resolve dns server %s via %s: %w", host, e.dnsBindInterface, lastErr)
		}
		return nil, fmt.Errorf("no usable IP for dns server %s via %s", host, e.dnsBindInterface)
	}
	return ips, nil
}

// underlayInfo summarizes which address families have a non-Hysteria route in
// table main and resolves the outbound WAN device for any destination IP.
type underlayInfo struct {
	known   bool
	hasV4   bool
	hasV6   bool
	candsV4 []routeCandidate
	candsV6 []routeCandidate
	ours    map[string]struct{}
}

func detectUnderlay(runDir string) underlayInfo {
	ours, ok := hysteriaDeviceSet(runDir)
	if !ok {
		return underlayInfo{}
	}
	v4, err4 := readRouteParents(routeFamilyV4)
	v6, err6 := readRouteParents(routeFamilyV6)
	if err4 != nil && err6 != nil {
		return underlayInfo{}
	}
	_, hasV4 := pickRouteParent(v4, net.IPv4(1, 1, 1, 1), ours)
	_, hasV6 := pickRouteParent(v6, net.ParseIP("2001:4860:4860::8888"), ours)
	if !hasV4 && !hasV6 {
		return underlayInfo{}
	}
	return underlayInfo{
		known:   true,
		hasV4:   hasV4,
		hasV6:   hasV6,
		candsV4: v4,
		candsV6: v6,
		ours:    ours,
	}
}

func (u underlayInfo) allowsIP(ip net.IP) bool {
	if !u.known {
		return true
	}
	if ip.To4() != nil {
		return u.hasV4
	}
	return u.hasV6
}

func (u underlayInfo) deviceFor(ip net.IP) string {
	if !u.known || ip == nil || ip.IsLoopback() {
		return ""
	}
	cands := u.candsV6
	if ip.To4() != nil {
		cands = u.candsV4
	}
	parent, ok := pickRouteParent(cands, ip, u.ours)
	if !ok {
		return ""
	}
	return parent.Dev
}

func isUsableDiscoveredIP(ip net.IP, fromDNS bool) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if fromDNS && ip.IsLoopback() {
		return false
	}
	return true
}

func canonicalIPKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.To16().String()
}

func (e discoveryEnv) bindDeviceForDNS(u underlayInfo, host string) string {
	if e.dnsBindInterface != "" {
		return e.dnsBindInterface
	}
	if ip := net.ParseIP(host); ip != nil {
		return u.deviceFor(ip)
	}
	return ""
}

func (e discoveryEnv) dialerForTarget(u underlayInfo, host string) *net.Dialer {
	d := &net.Dialer{Timeout: e.timeout}
	if dev := e.bindDeviceForDNS(u, host); dev != "" {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			return bindRawConnToDevice(c, dev)
		}
	}
	return d
}

func (e discoveryEnv) exchangeDNS(ctx context.Context, srv parsedDNSServer, u underlayInfo, tunFam interfaceFamilies, msg *dns.Msg) (*dns.Msg, error) {
	if e.dnsBindInterface != "" {
		if srv.Scheme == dnsSchemeSystem {
			return e.exchangeTunnelFallback(ctx, u, tunFam, msg)
		}
		if ip := net.ParseIP(srv.Host); ip != nil {
			if ip.IsLoopback() || !tunFam.allowsIP(ip) {
				// Never query loopback (dnsmasq may fall back to WAN) or an
				// address family unsupported on the tunnel interface.
				return e.exchangeTunnelFallback(ctx, u, tunFam, msg)
			}
		}
	}

	switch srv.Scheme {
	case dnsSchemeSystem:
		servers, err := loadSystemNameservers(e.resolvConfPath)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ns := range servers {
			resp, qerr := e.exchangeDNS(ctx, ns, u, tunFam, msg)
			if qerr == nil {
				return resp, nil
			}
			lastErr = qerr
		}
		if lastErr == nil {
			lastErr = errors.New("no system nameservers configured")
		}
		return nil, lastErr

	case dnsSchemeUDP:
		resp, err := e.exchangeRawDNS(ctx, "udp", srv.hostPort(), srv.Host, "", u, tunFam, msg)
		if err == nil && resp != nil && resp.Truncated {
			tcpResp, tcpErr := e.exchangeRawDNS(ctx, "tcp", srv.hostPort(), srv.Host, "", u, tunFam, msg)
			if tcpErr == nil {
				return tcpResp, nil
			}
		}
		return resp, err

	case dnsSchemeTCP:
		return e.exchangeRawDNS(ctx, "tcp", srv.hostPort(), srv.Host, "", u, tunFam, msg)

	case dnsSchemeTLS:
		return e.exchangeRawDNS(ctx, "tcp-tls", srv.hostPort(), srv.Host, srv.ServerName, u, tunFam, msg)

	case dnsSchemeHTTPS:
		wire, err := msg.Pack()
		if err != nil {
			return nil, err
		}
		dialer := e.dialerForTarget(u, srv.Host)
		dialCtx := func(dctx context.Context, network, addr string) (net.Conn, error) {
			if net.ParseIP(srv.Host) == nil {
				if h, p, serr := net.SplitHostPort(addr); serr == nil && net.ParseIP(h) == nil {
					if e.dnsBindInterface != "" {
						ips, rerr := e.resolveTunnelServerHost(dctx, h, tunFam)
						if rerr != nil {
							return nil, rerr
						}
						var lastDialErr error
						for _, ip := range ips {
							perIPDialer := e.dialerForTarget(u, ip.String())
							conn, cerr := perIPDialer.DialContext(dctx, network, net.JoinHostPort(ip.String(), p))
							if cerr == nil {
								return conn, nil
							}
							lastDialErr = cerr
						}
						return nil, lastDialErr
					}
					ips, rerr := net.DefaultResolver.LookupIP(dctx, "ip", h)
					if rerr == nil && len(ips) > 0 {
						for _, ip := range ips {
							if !u.allowsIP(ip) {
								continue
							}
							perIPDialer := e.dialerForTarget(u, ip.String())
							conn, cerr := perIPDialer.DialContext(dctx, network, net.JoinHostPort(ip.String(), p))
							if cerr == nil {
								return conn, nil
							}
						}
					}
				}
			}
			return dialer.DialContext(dctx, network, addr)
		}
		var hc *stdHTTP.Client
		if e.httpClientFn != nil {
			hc = e.httpClientFn(dialCtx, srv.ServerName, e.timeout)
		} else {
			hc = &stdHTTP.Client{
				Timeout: e.timeout,
				Transport: &stdHTTP.Transport{
					DialContext:     dialCtx,
					TLSClientConfig: &tls.Config{ServerName: srv.ServerName},
				},
			}
		}
		req, err := stdHTTP.NewRequestWithContext(ctx, stdHTTP.MethodPost, srv.HTTPSURL, bytes.NewReader(wire))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != stdHTTP.StatusOK {
			return nil, fmt.Errorf("doh server returned HTTP %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
		if err != nil {
			return nil, err
		}
		out := new(dns.Msg)
		if err := out.Unpack(body); err != nil {
			return nil, err
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported dns scheme %q", srv.Scheme)
	}
}

func (e discoveryEnv) exchangeTunnelFallback(ctx context.Context, u underlayInfo, tunFam interfaceFamilies, msg *dns.Msg) (*dns.Msg, error) {
	servers := e.tunnelFallbackServers(tunFam)
	var lastErr error
	for _, ns := range servers {
		resp, err := e.exchangeDNS(ctx, ns, u, tunFam, msg)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no usable tunnel DNS servers for interface %s", e.dnsBindInterface)
	}
	return nil, lastErr
}

func (e discoveryEnv) exchangeRawDNS(
	ctx context.Context,
	netProto, addr, targetHost, tlsServerName string,
	u underlayInfo,
	tunFam interfaceFamilies,
	msg *dns.Msg,
) (*dns.Msg, error) {
	dialAddr := addr
	dialHost := targetHost
	if net.ParseIP(targetHost) == nil {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var ips []net.IP
		if e.dnsBindInterface != "" {
			ips, err = e.resolveTunnelServerHost(ctx, targetHost, tunFam)
		} else {
			ips, err = net.DefaultResolver.LookupIP(ctx, "ip", targetHost)
		}
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("resolve dns server %s: %w", targetHost, err)
		}
		chosen := ips[0]
		if e.dnsBindInterface == "" {
			for _, ip := range ips {
				if u.allowsIP(ip) {
					chosen = ip
					break
				}
			}
		}
		dialHost = chosen.String()
		dialAddr = net.JoinHostPort(dialHost, port)
	}

	if e.rawDNSExchangeFn != nil {
		return e.rawDNSExchangeFn(ctx, netProto, dialAddr, e.bindDeviceForDNS(u, dialHost), tlsServerName, msg)
	}

	c := &dns.Client{
		Net:     netProto,
		Timeout: e.timeout,
		Dialer:  e.dialerForTarget(u, dialHost),
	}
	if netProto == "tcp-tls" {
		c.TLSConfig = &tls.Config{ServerName: tlsServerName}
	}
	resp, _, err := c.ExchangeContext(ctx, msg, dialAddr)
	return resp, err
}

func loadSystemNameservers(path string) ([]parsedDNSServer, error) {
	cfg, err := dns.ClientConfigFromFile(path)
	if err != nil {
		return nil, err
	}
	port := cfg.Port
	if port == "" {
		port = "53"
	}
	out := make([]parsedDNSServer, 0, len(cfg.Servers))
	for _, s := range cfg.Servers {
		host := strings.Trim(s, "[]")
		if ip := net.ParseIP(host); ip != nil {
			out = append(out, parsedDNSServer{
				Scheme: dnsSchemeUDP,
				Host:   ip.String(),
				Port:   port,
			})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no nameservers found in %s", path)
	}
	return out, nil
}

func (e discoveryEnv) lookupHostQType(
	ctx context.Context,
	srv parsedDNSServer,
	u underlayInfo,
	tunFam interfaceFamilies,
	host string,
	qtype uint16,
) ([]net.IP, error) {
	current := dns.Fqdn(host)
	visited := make(map[string]struct{}, maxResolveCNAMEDepth)

	for depth := 0; depth < maxResolveCNAMEDepth; depth++ {
		key := strings.ToLower(current)
		if _, seen := visited[key]; seen {
			return nil, fmt.Errorf("cname loop while resolving %s", host)
		}
		visited[key] = struct{}{}

		m := new(dns.Msg)
		m.SetQuestion(current, qtype)
		m.RecursionDesired = true
		m.SetEdns0(4096, false)

		resp, err := e.exchangeDNS(ctx, srv, u, tunFam, m)
		if err != nil {
			return nil, err
		}
		if resp == nil {
			return nil, errors.New("empty dns response")
		}
		if resp.Rcode == dns.RcodeNameError {
			return nil, nil
		}
		if resp.Rcode != dns.RcodeSuccess {
			return nil, fmt.Errorf("dns rcode %s for %s", dns.RcodeToString[resp.Rcode], host)
		}

		var ips []net.IP
		var nextCNAME string
		for _, rr := range resp.Answer {
			switch rec := rr.(type) {
			case *dns.A:
				if qtype == dns.TypeA && isUsableDiscoveredIP(rec.A, true) {
					ips = append(ips, rec.A.To4())
				}
			case *dns.AAAA:
				if qtype == dns.TypeAAAA && isUsableDiscoveredIP(rec.AAAA, true) {
					ips = append(ips, rec.AAAA.To16())
				}
			case *dns.CNAME:
				if strings.EqualFold(rec.Hdr.Name, current) && rec.Target != "" {
					nextCNAME = dns.Fqdn(rec.Target)
				} else if nextCNAME == "" && rec.Target != "" {
					nextCNAME = dns.Fqdn(rec.Target)
				}
			}
		}
		if len(ips) > 0 || nextCNAME == "" {
			return ips, nil
		}
		current = nextCNAME
	}
	return nil, fmt.Errorf("cname chain exceeded %d hops for %s", maxResolveCNAMEDepth, host)
}

func (e discoveryEnv) resolveCandidates(
	ctx context.Context,
	entries []string,
	dnsOverride string,
	portHopRange string,
) ([]resolvedServerCandidate, underlayInfo, error) {
	srv, err := parseDNSServerOverride(dnsOverride)
	if err != nil {
		return nil, underlayInfo{}, err
	}
	if portHopRange != "" {
		if err := validatePortHopRange(portHopRange); err != nil {
			return nil, underlayInfo{}, err
		}
	}

	var tunFam interfaceFamilies
	if e.dnsBindInterface != "" {
		tunFam, err = e.interfaceFamilies(e.dnsBindInterface)
		if err != nil {
			return nil, underlayInfo{}, err
		}
	}

	u := detectUnderlay(e.runDir)
	seen := make(map[string]struct{})
	var out []resolvedServerCandidate
	var lastErr error

	addCandidate := func(ip net.IP, portSpec, origin string, fromDNS bool) {
		if !isUsableDiscoveredIP(ip, fromDNS) || !u.allowsIP(ip) {
			return
		}
		ipStr := canonicalIPKey(ip)
		dedupKey := ipStr + "|" + portSpec
		if _, dup := seen[dedupKey]; dup {
			return
		}
		seen[dedupKey] = struct{}{}
		out = append(out, resolvedServerCandidate{
			IP:       ip,
			PortSpec: portSpec,
			DialAddr: net.JoinHostPort(ipStr, portSpec),
			Origin:   origin,
		})
	}

	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		host, portSpec, _ := parseServerAddrString(entry)
		if portHopRange != "" {
			portSpec = portHopRange
		}
		if ip := net.ParseIP(host); ip != nil {
			addCandidate(ip, portSpec, "", false)
			continue
		}

		type familyRes struct {
			ips []net.IP
			err error
		}
		var (
			wg    sync.WaitGroup
			resV4 familyRes
			resV6 familyRes
		)
		if !u.known || u.hasV4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resV4.ips, resV4.err = e.lookupHostQType(ctx, srv, u, tunFam, host, dns.TypeA)
			}()
		}
		if !u.known || u.hasV6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resV6.ips, resV6.err = e.lookupHostQType(ctx, srv, u, tunFam, host, dns.TypeAAAA)
			}()
		}
		wg.Wait()

		sortResolvedIPs(resV4.ips)
		sortResolvedIPs(resV6.ips)
		for _, ip := range resV4.ips {
			addCandidate(ip, portSpec, host, true)
		}
		for _, ip := range resV6.ips {
			addCandidate(ip, portSpec, host, true)
		}
		if len(resV4.ips) == 0 && len(resV6.ips) == 0 {
			if resV4.err != nil {
				lastErr = resV4.err
			} else if resV6.err != nil {
				lastErr = resV6.err
			}
		}
	}

	if len(out) == 0 {
		if lastErr != nil {
			return nil, u, fmt.Errorf("failed to resolve any usable server addresses: %w", lastErr)
		}
		return nil, u, errors.New("no usable server addresses discovered")
	}
	return out, u, nil
}

func sortResolvedIPs(ips []net.IP) {
	sort.Slice(ips, func(i, j int) bool {
		ai, aj := ips[i].To16(), ips[j].To16()
		if ai != nil && aj != nil {
			return bytes.Compare(ai, aj) < 0
		}
		return ips[i].String() < ips[j].String()
	})
}

type abortableConnFactory struct {
	base   client.ConnFactory
	mu     sync.Mutex
	closed bool
	conns  []net.PacketConn
}

func (f *abortableConnFactory) New(addr net.Addr) (net.PacketConn, error) {
	pc, err := f.base.New(addr)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		_ = pc.Close()
		return nil, net.ErrClosed
	}
	f.conns = append(f.conns, pc)
	f.mu.Unlock()
	return pc, nil
}

func (f *abortableConnFactory) abort() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	conns := f.conns
	f.conns = nil
	f.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func probeTCPConnect(ip net.IP, port int, u underlayInfo, timeout time.Duration) (bool, time.Duration) {
	if ip == nil || port < 1 || port > 65535 {
		return false, 0
	}
	d := &net.Dialer{Timeout: timeout}
	if dev := u.deviceFor(ip); dev != "" {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			return bindRawConnToDevice(c, dev)
		}
	}
	start := time.Now()
	conn, err := d.Dial("tcp", net.JoinHostPort(canonicalIPKey(ip), strconv.Itoa(port)))
	elapsed := time.Since(start)
	if err != nil {
		return false, 0
	}
	_ = conn.Close()
	return true, elapsed
}

func rankCandidatesByQUICProbe(
	v *viper.Viper,
	cands []resolvedServerCandidate,
	u underlayInfo,
	timeout time.Duration,
	requireReachable bool,
	tcpProbePort int,
) []resolvedServerCandidate {
	if len(cands) == 0 || v == nil {
		return cands
	}
	if len(cands) == 1 && !requireReachable {
		return cands
	}
	if err := v.ReadInConfig(); err != nil {
		if requireReachable {
			return nil
		}
		return cands
	}
	var baseCfg clientConfig
	if err := v.Unmarshal(&baseCfg); err != nil {
		if requireReachable {
			return nil
		}
		return cands
	}
	if timeout <= 0 {
		timeout = defaultResolveProbeTimeout
	}

	type scored struct {
		idx       int
		cand      resolvedServerCandidate
		udpOK     bool
		tcpOK     bool
		reachable bool
		rtt       time.Duration
	}
	results := make([]scored, len(cands))
	sem := make(chan struct{}, defaultResolveMaxServers)
	var wg sync.WaitGroup

	for i, cand := range cands {
		results[i] = scored{idx: i, cand: cand}
		wg.Add(1)
		go func(i int, cand resolvedServerCandidate) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var (
				probeWG sync.WaitGroup
				udpOK   bool
				udpRTT  time.Duration
				tcpOK   bool
				tcpRTT  time.Duration
			)

			probeWG.Add(1)
			go func() {
				defer probeWG.Done()
				cfg := baseCfg
				cfg.Server = cand.DialAddr
				if cfg.TLS.SNI == "" && cand.Origin != "" {
					cfg.TLS.SNI = cand.Origin
				}
				if dev := u.deviceFor(cand.IP); dev != "" && cfg.QUIC.Sockopts.BindInterface == nil {
					if (&sockopts.SocketOptions{BindInterface: &dev}).CheckSupported() == nil {
						cfg.QUIC.Sockopts.BindInterface = &dev
					}
				}
				hyCfg, err := cfg.Config()
				if err != nil {
					return
				}
				baseFactory := hyCfg.ConnFactory
				if baseFactory == nil {
					return
				}
				af := &abortableConnFactory{base: baseFactory}
				hyCfg.ConnFactory = af

				timer := time.AfterFunc(timeout, af.abort)
				start := time.Now()
				c, _, err := client.NewClient(hyCfg)
				elapsed := time.Since(start)
				timer.Stop()
				if err == nil {
					_ = c.Close()
					udpOK = true
					udpRTT = elapsed
				} else {
					af.abort()
				}
			}()

			if tcpProbePort > 0 && cand.IP != nil {
				probeWG.Add(1)
				go func() {
					defer probeWG.Done()
					tcpOK, tcpRTT = probeTCPConnect(cand.IP, tcpProbePort, u, timeout)
				}()
			}

			probeWG.Wait()
			results[i].udpOK = udpOK
			results[i].tcpOK = tcpOK
			results[i].reachable = udpOK || tcpOK
			switch {
			case udpOK && tcpOK:
				if tcpRTT < udpRTT {
					results[i].rtt = tcpRTT
				} else {
					results[i].rtt = udpRTT
				}
			case udpOK:
				results[i].rtt = udpRTT
			case tcpOK:
				results[i].rtt = tcpRTT
			}
		}(i, cand)
	}
	wg.Wait()

	rankClass := func(r scored) int {
		switch {
		case r.udpOK && r.tcpOK:
			return 0
		case r.udpOK:
			return 1
		case r.tcpOK:
			return 2
		default:
			return 3
		}
	}

	sort.SliceStable(results, func(i, j int) bool {
		ci, cj := rankClass(results[i]), rankClass(results[j])
		if ci != cj {
			return ci < cj
		}
		if results[i].reachable {
			return results[i].rtt < results[j].rtt
		}
		return results[i].idx < results[j].idx
	})

	anyReachable := false
	for _, r := range results {
		if r.reachable {
			anyReachable = true
			break
		}
	}

	if requireReachable && !anyReachable {
		return nil
	}

	sorted := make([]resolvedServerCandidate, 0, len(results))
	for _, r := range results {
		if anyReachable && !r.reachable {
			continue
		}
		sorted = append(sorted, r.cand)
	}
	return sorted
}

func runResolveServersCmd(cmd *cobra.Command, args []string) error {
	cmd.SilenceUsage = true
	if resolveValidateDNSFlag {
		_, err := parseDNSServerOverride(resolveDNSServerFlag)
		return err
	}
	if len(args) == 0 {
		return errors.New("at least one server entry is required")
	}

	env := defaultDiscoveryEnv(resolveDNSTimeoutFlag)
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cands, u, err := env.resolveCandidates(ctx, args, resolveDNSServerFlag, resolvePortHopFlag)
	if err != nil {
		return err
	}
	if resolveTCPProbePortFlag < 0 || resolveTCPProbePortFlag > 65535 {
		return fmt.Errorf("invalid --tcp-probe port %d", resolveTCPProbePortFlag)
	}
	if resolveProbeFlag && (len(cands) > 1 || resolveRequireReachableFlag) {
		cands = rankCandidatesByQUICProbe(defaultViper, cands, u, resolveProbeTimeoutFlag, resolveRequireReachableFlag, resolveTCPProbePortFlag)
		if resolveRequireReachableFlag && len(cands) == 0 {
			return errors.New("no candidate server passed reachability probe")
		}
	}
	if resolveMaxFlag > 0 && len(cands) > resolveMaxFlag {
		cands = cands[:resolveMaxFlag]
	}

	var out strings.Builder
	for _, c := range cands {
		out.WriteString(c.DialAddr)
		out.WriteByte('\t')
		out.WriteString(c.Origin)
		out.WriteByte('\n')
	}
	_, err = io.WriteString(cmd.OutOrStdout(), out.String())
	return err
}
