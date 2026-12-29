#!/bin/sh

[ -x /usr/sbin/pppd ] || exit 0
[ -x /usr/bin/hysteria2-ppp ] || exit 0
# Sourced further down for the server claim pool. Guarded here with the rest
# because netifd globs this directory once at startup: a source that fails takes
# the whole file with it, and the protocol would be missing from the dropdown
# with nothing logged to say why.
[ -r /usr/libexec/hysteria2-ppp-common ] || exit 0

# INCLUDE_ONLY is assigned on its own line, and a second flag answers "am I the
# top-level script", because those are two different questions and the obvious
# way of writing this gets the second one wrong.
#
# "INCLUDE_ONLY=1 . ./ppp.sh" looks like it scopes the assignment to that one
# command, but "." is a POSIX special built-in, and an assignment prefixed to a
# special built-in persists in the shell afterwards. INCLUDE_ONLY would still be
# set at the bottom of this file, add_protocol would never run, and netifd would
# never learn this protocol exists -- while LuCI, which registers the protocol
# client-side, would still offer it and accept a full configuration for it.
#
# This is the structure upstream uses in comgt's 3g.sh for the same reason.
[ -n "$INCLUDE_ONLY" ] || {
	NOT_INCLUDED=1
	INCLUDE_ONLY=1

	. /lib/functions.sh
	. /lib/functions/network.sh
	. ../netifd-proto.sh
	. ./ppp.sh
	init_proto "$@"
}

# Multilink PPP across several access concentrators.
#
# One PPP link is one pppd. That is not an implementation detail to work around:
# MP is a bundle of independent links, each running its own LCP and its own
# authentication, joined through a host-wide database rather than by any of them
# being told about the others. N servers therefore means N pppd, and netifd holds
# exactly one process per interface -- a second proto_run_command SIGKILLs the
# incumbent rather than adding to it -- so only one of them can be netifd's.
#
# That one owns the network device, because it is the process that created the
# PPP unit and there is no way to hand a unit over. Its death is a full interface
# rebuild, which is the correct netifd semantic. What it is NOT is tied to a
# particular server: it dials whatever the claim pool gives it, and when its own
# transport dies it stays alive holding the bundle while a supervisor redials
# that server as an ordinary member. No link is worth more than any other.
unset HYSTERIA_TEST_RUN_DIR
. /usr/libexec/hysteria2-ppp-common

hysteria_link_env() { echo "/var/run/hysteria-$1.link"; }
# hysteria_gate_file and hysteria_sup_pid are in hysteria2-ppp-common, which is
# sourced above: the status reader needs both and has no business sourcing a
# netifd protocol handler to reach them. HYSTERIA_MAX_LINKS, the number of
# servers one interface will bundle, is there too, because the sweep of the
# learned-MTU files is bounded by it.

hysteria_yaml_quote() {
	# printf, not echo: BusyBox is built with FEATURE_FANCY_ECHO, so echo eats a
	# leading -n/-e/-E. This handles the auth token, the obfuscation password and
	# the camouflage secret.
	printf "'%s'" "$(printf '%s' "$1" | sed "s/'/''/g")"
}

# pppd's options-file grammar: double quotes with backslash escapes. Used for
# the holder's option file below, and mirrored by ppp_quote in hysteria-ppp-link
# for the members'.
hysteria_ppp_quote() {
	printf '"%s"' "$(printf '%s' "$1" | sed -e 's/[\\"]/\\&/g')"
}

# The shell sink, matching hysteria_yaml_quote for the YAML one. A value that
# crosses into a file which then gets sourced must have its single quotes
# rewritten as the '\'' dance -- the only form a POSIX shell reads back
# unchanged.
#
# Not cosmetic. These values are free-form operator strings from plain LuCI text
# fields, validated by nothing. An apostrophe in a PPP password ends the quoted
# string early, and "." is a special builtin, so the syntax error takes the whole
# supervisor down at its source line -- before its log() exists, with stderr
# already on /dev/null. Every member dies silently while the holder comes up
# fine, because pppd is handed the password as an argv word with no second
# parse: an interface at one link's throughput, forever, with nothing logged.
# A value containing "';" would run as root, once per supervisor.
hysteria_env_line() {
	printf "%s='%s'\n" "$1" "$(printf '%s' "$2" | sed "s/'/'\\\\''/g")"
}

# hysteria_validate prints a reason code and fails for a configuration that
# cannot work, so setup can name it and stop rather than redial on it forever.
#
# Every case here is one the client itself does not catch. Two of them are worse
# than a rejected config: the client starts, the interface comes up, and the
# connection silently never establishes.
# hysteria_valid_port checks whether $1 is a decimal port in 1..65535.
hysteria_valid_port() {
	case "$1" in
	"" | *[!0-9]* | 0* | ??????*) return 1 ;;
	esac
	[ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

# hysteria_valid_port_hop_range validates a comma-separated port/range union
# (e.g. "20000-50000" or "443,20000-30000") and requires at least 2 ports total.
hysteria_valid_port_hop_range() {
	local spec="$1" rest seg lo hi total=0

	[ -n "$spec" ] || return 1
	case "$spec" in
	,* | *, | *,,* | *[!0-9,-]*) return 1 ;;
	esac

	rest="$spec,"
	while [ -n "$rest" ]; do
		seg="${rest%%,*}"
		rest="${rest#*,}"
		case "$seg" in
		*-*-* | -* | *-) return 1 ;;
		*-*)
			lo="${seg%-*}"
			hi="${seg#*-}"
			hysteria_valid_port "$lo" && hysteria_valid_port "$hi" || return 1
			[ "$lo" -le "$hi" ] || return 1
			total=$((total + hi - lo + 1))
			;;
		*)
			hysteria_valid_port "$seg" || return 1
			total=$((total + 1))
			;;
		esac
	done
	[ "$total" -ge 2 ]
}

# hysteria_duration_seconds parses a positive duration in seconds ("30", "30s",
# "1m") into HY_DUR_SEC and HY_DUR_NORM.
hysteria_duration_seconds() {
	local raw="$1" num mult=1 unit="s"

	HY_DUR_SEC="" HY_DUR_NORM=""
	case "$raw" in
	"" | *[!0-9smh]*) return 1 ;;
	*s) num="${raw%s}" ; mult=1 ; unit="s" ;;
	*m) num="${raw%m}" ; mult=60 ; unit="m" ;;
	*h) num="${raw%h}" ; mult=3600 ; unit="h" ;;
	*)  num="$raw" ; mult=1 ; unit="s" ;;
	esac
	case "$num" in
	"" | *[!0-9]* | 0* | ???????*) return 1 ;;
	esac
	HY_DUR_SEC=$((num * mult))
	HY_DUR_NORM="${num}${unit}"
	return 0
}

# hysteria_parse_hop_interval validates single ("30s") or range ("10s-30s")
# hop intervals (>= 5s), setting HY_HOP_SINGLE, HY_HOP_MIN and HY_HOP_MAX.
hysteria_parse_hop_interval() {
	local raw="$1" lo_raw hi_raw lo_sec hi_sec lo_norm hi_norm

	HY_HOP_SINGLE="" HY_HOP_MIN="" HY_HOP_MAX=""
	[ -n "$raw" ] || return 0
	case "$raw" in
	*-*-* | -* | *-) return 1 ;;
	*-*)
		lo_raw="${raw%-*}"
		hi_raw="${raw#*-}"
		hysteria_duration_seconds "$lo_raw" || return 1
		lo_sec="$HY_DUR_SEC" ; lo_norm="$HY_DUR_NORM"
		hysteria_duration_seconds "$hi_raw" || return 1
		hi_sec="$HY_DUR_SEC" ; hi_norm="$HY_DUR_NORM"
		[ "$lo_sec" -ge 5 ] && [ "$lo_sec" -le "$hi_sec" ] || return 1
		HY_HOP_MIN="$lo_norm"
		HY_HOP_MAX="$hi_norm"
		return 0
		;;
	*)
		hysteria_duration_seconds "$raw" || return 1
		[ "$HY_DUR_SEC" -ge 5 ] || return 1
		HY_HOP_SINGLE="$HY_DUR_NORM"
		return 0
		;;
	esac
}

hysteria_is_ipv4() {
	local ip="$1" a b c d rest
	case "$ip" in
	"" | *[!0-9.]* | .* | *. | *..*) return 1 ;;
	esac
	rest="$ip."
	a="${rest%%.*}" ; rest="${rest#*.}"
	b="${rest%%.*}" ; rest="${rest#*.}"
	c="${rest%%.*}" ; rest="${rest#*.}"
	d="${rest%%.*}" ; rest="${rest#*.}"
	[ -z "$rest" ] || return 1
	for oct in "$a" "$b" "$c" "$d"; do
		case "$oct" in
		"" | ???*?) return 1 ;;
		0?*) return 1 ;;
		esac
		[ "$oct" -ge 0 ] && [ "$oct" -le 255 ] || return 1
	done
	[ "$ip" != "0.0.0.0" ]
}

hysteria_is_ipv6() {
	local ip="$1"
	case "$ip" in
	"" | *:*:*) ;;
	*) return 1 ;;
	esac
	case "$ip" in
	*[!0-9A-Fa-f:.]* | :::* | *:::*) return 1 ;;
	"::" | "0:0:0:0:0:0:0:0") return 1 ;;
	esac
	return 0
}

hysteria_is_domain() {
	local h="${1%.}" rest lbl all_num=1
	[ -n "$h" ] && [ "${#h}" -le 253 ] || return 1
	case "$h" in
	.* | *. | *..* | *[!A-Za-z0-9.-]*) return 1 ;;
	esac
	rest="$h."
	while [ -n "$rest" ]; do
		lbl="${rest%%.*}"
		rest="${rest#*.}"
		[ -n "$lbl" ] && [ "${#lbl}" -le 63 ] || return 1
		case "$lbl" in
		-* | *-) return 1 ;;
		*[!0-9]*) all_num=0 ;;
		esac
	done
	[ "$all_num" = 0 ]
}

# hysteria_valid_dns_server validates the service discovery DNS override syntax:
# IP, IP:port, [IPv6], [IPv6]:port, udp://IP[:port], tcp://IP[:port],
# tls://host-or-IP[:port], https://host-or-IP[:port][/path].
hysteria_valid_dns_server() {
	local spec="$1" scheme authority path host port allow_domain=0

	[ -n "$spec" ] || return 0
	case "$spec" in
	*" "* | *"	"* | *"?"* | *"#"* | *"@"*) return 1 ;;
	*://*)
		scheme="${spec%%://*}"
		authority="${spec#*://}"
		case "$scheme" in
		udp | UDP | tcp | TCP)
			allow_domain=0
			case "$authority" in
			*/) authority="${authority%/}" ;;
			*/*) return 1 ;;
			esac
			;;
		tls | TLS)
			allow_domain=1
			case "$authority" in
			*/) authority="${authority%/}" ;;
			*/*) return 1 ;;
			esac
			;;
		https | HTTPS)
			allow_domain=1
			case "$authority" in
			*/*)
				path="/${authority#*/}"
				authority="${authority%%/*}"
				[ -n "$path" ] || return 1
				;;
			esac
			;;
		*)
			return 1
			;;
		esac
		;;
	*)
		authority="$spec"
		allow_domain=0
		;;
	esac

	[ -n "$authority" ] || return 1
	case "$authority" in
	\[*\]:*)
		host="${authority#\[}"
		port="${host#*\]}"
		host="${host%%\]*}"
		port="${port#:}"
		hysteria_valid_port "$port" || return 1
		hysteria_is_ipv6 "$host" || return 1
		return 0
		;;
	\[*\])
		host="${authority#\[}"
		host="${host%\]}"
		hysteria_is_ipv6 "$host" || return 1
		return 0
		;;
	*:*:*)
		hysteria_is_ipv6 "$authority" || return 1
		return 0
		;;
	*:*)
		host="${authority%:*}"
		port="${authority##*:}"
		hysteria_valid_port "$port" || return 1
		;;
	*)
		host="$authority"
		;;
	esac

	if hysteria_is_ipv4 "$host"; then
		return 0
	fi
	if [ "$allow_domain" = 1 ] && hysteria_is_domain "$host"; then
		return 0
	fi
	return 1
}

# hysteria_replace_server_port replaces any port or port range on $1 with $2.
hysteria_replace_server_port() {
	local srv="$1" port_spec="$2" host
	case "$srv" in
	\[*\]:*)
		host="${srv%%\]*}]"
		;;
	\[*\])
		host="$srv"
		;;
	*:*:*)
		host="[$srv]"
		;;
	*:*)
		host="${srv%:*}"
		;;
	*)
		host="$srv"
		;;
	esac
	printf '%s:%s\n' "$host" "$port_spec"
}

# hysteria_normalize_bandwidth normalizes a per-link bandwidth setting $1 into
# HY_BW_VAL:
#   empty / 0 / auto / bbr -> "" (omit from YAML so client uses BBR)
#   <int> <unit>           -> "<int> <bps|kbps|mbps|gbps|tbps>"
hysteria_normalize_bandwidth() {
	local raw="$1" s num rest unit

	HY_BW_VAL=""
	s="$raw"
	while :; do
		case "$s" in
		" "* | "	"*) s="${s#?}" ;;
		*" " | *"	") s="${s%?}" ;;
		*) break ;;
		esac
	done

	if [ -z "$s" ]; then
		return 0
	fi

	case "$s" in
	0 | [aA][uU][tT][oO] | [bB][bB][rR])
		HY_BW_VAL=""
		return 0
		;;
	esac

	num=""
	rest="$s"
	while [ -n "$rest" ]; do
		case "$rest" in
		[0-9]*)
			num="$num${rest%"${rest#?}"}"
			rest="${rest#?}"
			;;
		*)
			break
			;;
		esac
	done
	case "$num" in
	"" | 0* | ???????????*) return 1 ;;
	esac

	while :; do
		case "$rest" in
		" "* | "	"*) rest="${rest#?}" ;;
		*) break ;;
		esac
	done

	case "$rest" in
	[bB] | [bB][pP][sS]) unit="bps" ;;
	[kK] | [kK][bB] | [kK][bB][pP][sS]) unit="kbps" ;;
	[mM] | [mM][bB] | [mM][bB][pP][sS]) unit="mbps" ;;
	[gG] | [gG][bB] | [gG][bB][pP][sS]) unit="gbps" ;;
	[tT] | [tT][bB] | [tT][bB][pP][sS]) unit="tbps" ;;
	*) return 1 ;;
	esac

	HY_BW_VAL="$num $unit"
	return 0
}

# hysteria_normalize_transport normalizes option transport into HY_TRANSPORT_MODE:
#   empty / udp                  -> udp
#   dual / both                  -> dual
#   faketcp / fake-tcp / tcp     -> faketcp
hysteria_normalize_transport() {
	HY_TRANSPORT_MODE=""
	case "$1" in
	"" | udp | UDP) HY_TRANSPORT_MODE=udp ;;
	dual | DUAL | both | BOTH) HY_TRANSPORT_MODE=dual ;;
	faketcp | FAKETCP | fake-tcp | tcp) HY_TRANSPORT_MODE=faketcp ;;
	*) return 1 ;;
	esac
	return 0
}

# hysteria_faketcp_probe_port picks the TCP port probed during DNS discovery:
# explicit faketcp_port if set, else the server's own numeric port, else 443.
hysteria_faketcp_probe_port() {
	local srv="$1" port=""
	if [ -n "$faketcp_port" ]; then
		echo "$faketcp_port"
		return 0
	fi
	case "$srv" in
	\[*\]:*) port="${srv#*]:}" ;;
	\[*\] | *:*:*) port="" ;;
	*:*) port="${srv##*:}" ;;
	esac
	if hysteria_valid_port "$port"; then
		echo "$port"
	else
		echo "443"
	fi
}

hysteria_validate() {
	case "$obfs_type" in
	"" | plain) ;;
	salamander | gecko)
		# Both wrap the packet with a keyed cipher, so neither works without one.
		[ -n "$obfs_password" ] || {
			echo "OBFS_PASSWORD_MISSING"
			return 1
		}
		;;
	*)
		echo "OBFS_TYPE_INVALID"
		return 1
		;;
	esac

	if [ "$port_hop_enabled" = 1 ]; then
		if [ -z "$port_hop_range" ]; then
			echo "PORT_HOP_RANGE_MISSING"
			return 1
		fi
		if ! hysteria_valid_port_hop_range "$port_hop_range"; then
			echo "PORT_HOP_RANGE_INVALID"
			return 1
		fi
	fi

	if [ -n "$hop_interval" ]; then
		if ! hysteria_parse_hop_interval "$hop_interval"; then
			echo "HOP_INTERVAL_INVALID"
			return 1
		fi
	fi

	if [ "$dns_discovery" = 1 ] && [ -n "$dns_server" ]; then
		if ! hysteria_valid_dns_server "$dns_server"; then
			echo "DNS_SERVER_INVALID"
			return 1
		fi
	fi

	if ! hysteria_normalize_bandwidth "$bandwidth_up" || ! hysteria_normalize_bandwidth "$bandwidth_down"; then
		echo "BANDWIDTH_INVALID"
		return 1
	fi

	local HY_TRANSPORT_MODE=""
	if ! hysteria_normalize_transport "$transport"; then
		echo "TRANSPORT_INVALID"
		return 1
	fi
	if [ -n "$faketcp_port" ] && ! hysteria_valid_port "$faketcp_port"; then
		echo "FAKETCP_PORT_INVALID"
		return 1
	fi

	if ! hysteria_valid_max_links "$max_links"; then
		echo "MAX_LINKS_INVALID"
		return 1
	fi

	if [ "$camouflage_enabled" = 1 ]; then
		# The server refuses this pairing outright: camouflage recognises a flow
		# by its QUIC header, and obfuscation is precisely what hides that
		# header. The client does not check, so without this the link comes up
		# and simply never connects.
		case "$obfs_type" in
		"" | plain) ;;
		*)
			echo "OBFS_WITH_CAMOUFLAGE"
			return 1
			;;
		esac
		# A token is minted against the address of the concentrator it is for,
		# and each link of a bundle crosses a different one. The client takes
		# that address from whatever its own link dials, which is the only thing
		# that differs between the links; overriding it here would mint every
		# token against one concentrator, and the rest would relay their link to
		# the decoy. That failure is silent on both ends, so refuse the pairing
		# rather than let a bundle come up at one link's worth of capacity.
		if [ -n "$camouflage_server_ip" ] && { [ -n "$hysteria_extra_servers" ] || [ "$dns_discovery" = 1 ]; }; then
			echo "CAMOUFLAGE_SERVER_IP_MULTILINK"
			return 1
		fi
	fi

	return 0
}

# hysteria_write_config writes one client configuration. Everything except the
# server address is shared by every link in a bundle: the links differ only in
# which access concentrator they cross, and the subscriber the LNS authenticates
# is the same one either way.
#
# The Hysteria2 credential in particular must be identical on every link. The
# concentrator picks an LNS by hashing the subscriber's Hysteria2 identity, which
# is what makes independent concentrators choose the same one; two identities may
# hash apart, and links that reach different LNS cannot be bundled by either.
#
# The ppp.mtu line holds the configured MRU ceiling. The client records that
# figure as "for" in the learned-MTU file, and this whole file is what
# hysteria_mtu_key identifies, so a change of the figure discards what was
# learned against the other one.
hysteria_write_config() {
	local file="$1"
	local srv="$2"
	local origin="${3:-}"
	local slot_transport="${4:-}"
	local strip_hop="${5:-0}"
	local eff_sni="${sni:-$origin}"
	local HY_HOP_SINGLE="" HY_HOP_MIN="" HY_HOP_MAX="" HY_DUR_SEC="" HY_DUR_NORM=""

	hysteria_private_file "$file" || return 1

	echo "server: $(hysteria_yaml_quote "$srv")" >> "$file"
	[ -n "$auth" ] && echo "auth: $(hysteria_yaml_quote "$auth")" >> "$file"

	if [ -n "$eff_sni" ] || [ "$insecure" = 1 ] || [ -n "$pin_sha256" ] || [ -n "$ca" ]; then
		echo "tls:" >> "$file"
		[ -n "$eff_sni" ] && echo "  sni: $(hysteria_yaml_quote "$eff_sni")" >> "$file"
		[ "$insecure" = 1 ] && echo "  insecure: true" >> "$file"
		[ -n "$pin_sha256" ] && echo "  pinSHA256: $(hysteria_yaml_quote "$pin_sha256")" >> "$file"
		[ -n "$ca" ] && echo "  ca: $(hysteria_yaml_quote "$ca")" >> "$file"
	fi

	if [ "$slot_transport" = "faketcp" ]; then
		echo "transport:" >> "$file"
		echo "  type: faketcp" >> "$file"
		if [ -n "$hop_interval" ] && [ "$strip_hop" != 1 ]; then
			echo "  udp:" >> "$file"
			if hysteria_parse_hop_interval "$hop_interval" && [ -n "$HY_HOP_MIN" ]; then
				echo "    minHopInterval: $(hysteria_yaml_quote "$HY_HOP_MIN")" >> "$file"
				echo "    maxHopInterval: $(hysteria_yaml_quote "$HY_HOP_MAX")" >> "$file"
			elif [ -n "$HY_HOP_SINGLE" ]; then
				echo "    hopInterval: $(hysteria_yaml_quote "$HY_HOP_SINGLE")" >> "$file"
			else
				echo "    hopInterval: $(hysteria_yaml_quote "$hop_interval")" >> "$file"
			fi
		fi
		if [ -n "$faketcp_sni" ] || [ -n "$faketcp_secret" ]; then
			echo "  faketcp:" >> "$file"
			[ -n "$faketcp_sni" ] && echo "    sni: $(hysteria_yaml_quote "$faketcp_sni")" >> "$file"
			[ -n "$faketcp_secret" ] && echo "    secret: $(hysteria_yaml_quote "$faketcp_secret")" >> "$file"
		fi
	elif [ -n "$hop_interval" ]; then
		echo "transport:" >> "$file"
		echo "  type: udp" >> "$file"
		echo "  udp:" >> "$file"
		if hysteria_parse_hop_interval "$hop_interval" && [ -n "$HY_HOP_MIN" ]; then
			echo "    minHopInterval: $(hysteria_yaml_quote "$HY_HOP_MIN")" >> "$file"
			echo "    maxHopInterval: $(hysteria_yaml_quote "$HY_HOP_MAX")" >> "$file"
		elif [ -n "$HY_HOP_SINGLE" ]; then
			echo "    hopInterval: $(hysteria_yaml_quote "$HY_HOP_SINGLE")" >> "$file"
		else
			echo "    hopInterval: $(hysteria_yaml_quote "$hop_interval")" >> "$file"
		fi
	fi

	# Each obfuscation type keeps its settings under a key named after itself, so
	# the block is named from the type rather than assuming one of them. Writing a
	# gecko password under a salamander key is silent: the client reads no
	# password for the type it was told to use, and the link never connects.
	case "$obfs_type" in
	"" | plain) ;;
	*)
		echo "obfs:" >> "$file"
		echo "  type: $(hysteria_yaml_quote "$obfs_type")" >> "$file"
		echo "  $obfs_type:" >> "$file"
		echo "    password: $(hysteria_yaml_quote "$obfs_password")" >> "$file"
		if [ "$obfs_type" = "gecko" ]; then
			[ -n "$obfs_gecko_min_size" ] && echo "    minPacketSize: $obfs_gecko_min_size" >> "$file"
			[ -n "$obfs_gecko_max_size" ] && echo "    maxPacketSize: $obfs_gecko_max_size" >> "$file"
		fi
		;;
	esac

	local bw_up="" bw_down="" HY_BW_VAL=""
	if hysteria_normalize_bandwidth "$bandwidth_up"; then
		bw_up="$HY_BW_VAL"
	fi
	if hysteria_normalize_bandwidth "$bandwidth_down"; then
		bw_down="$HY_BW_VAL"
	fi
	if [ -n "$bw_up" ] || [ -n "$bw_down" ]; then
		echo "bandwidth:" >> "$file"
		[ -n "$bw_up" ] && echo "  up: $(hysteria_yaml_quote "$bw_up")" >> "$file"
		[ -n "$bw_down" ] && echo "  down: $(hysteria_yaml_quote "$bw_down")" >> "$file"
	fi

	[ "$fast_open" = 1 ] && echo "fastOpen: true" >> "$file"

	# Both members are overrides, so the block is written from the flag alone and
	# is usually just the flag: the secret comes from the Hysteria2 credential
	# above, and the address from the "server" line at the top of this same file,
	# which is the one thing that differs between the links of a bundle.
	if [ "$camouflage_enabled" = 1 ]; then
		echo "camouflage:" >> "$file"
		echo "  enabled: true" >> "$file"
		[ -n "$camouflage_secret" ] && echo "  secret: $(hysteria_yaml_quote "$camouflage_secret")" >> "$file"
		[ -n "$camouflage_server_ip" ] && echo "  serverIP: $(hysteria_yaml_quote "$camouflage_server_ip")" >> "$file"
	fi

	echo "ppp:" >> "$file"
	echo "  mode: nospawn" >> "$file"
	echo "  dataStreams: ${data_streams:-0}" >> "$file"
	# The configured MRU ceiling. In nospawn mode the client is pppd's pty child,
	# so pppd fixed its MRU before the client existed and nothing the client
	# measures could change it in this session -- telling it the number instead
	# means it skips a path measurement that would cost up to five seconds per
	# dial to learn something it cannot apply here.
	#
	# The configured figure rather than the one pppd was actually started with,
	# which may be lower after a previous session measured the path. What the
	# client offers here bounds what the server negotiates, so offering the
	# learned figure would make every session confirm the previous one's number
	# and a path that widened again could never be discovered. Offering the
	# ceiling each time keeps the measurement honest in both directions; see
	# hysteria_learned_mru.
	echo "  mtu: $mtu" >> "$file"
	[ -n "$origin" ] && echo "# origin: $origin" >> "$file"
	[ -n "$slot_transport" ] && echo "# transport: $slot_transport" >> "$file"

	return 0
}

proto_hysteria_init_config() {
	ppp_generic_init_config
	proto_config_add_string "server"
	# Additional access concentrators, one PPP link each, bundled with the first
	# by Multilink PPP at the LNS. There is no ordering significance: "server" is
	# simply the one an operator configures first, and losing it costs exactly
	# what losing any other costs.
	#
	# An array rather than a string, and that is the part worth getting right.
	# uci's __uci_element_to_blob skips a UCI_TYPE_LIST option outright when the
	# policy says string -- no error, no warning, the option simply never arrives.
	# Declaring it as an array is what makes "list extra_server" reachable at all;
	# it is the same bug openwrt/packages fixed in bonding.sh by turning
	# proto_config_add_string "slaves" into proto_config_add_array.
	#
	# Bare name, no ":type" suffix. netifd splits the name at the colon and keeps
	# the remainder as a UCI datatype for validation only -- it never reaches the
	# blobmsg type, and array elements are strings regardless, because netifd does
	# not populate the info[] that would say otherwise.
	proto_config_add_array "extra_server"
	proto_config_add_boolean "dns_discovery"
	proto_config_add_string "dns_server"
	proto_config_add_boolean "port_hop_enabled"
	proto_config_add_string "port_hop_range"
	proto_config_add_string "transport"
	proto_config_add_string "faketcp_port"
	proto_config_add_string "faketcp_sni"
	proto_config_add_string "faketcp_secret"
	proto_config_add_string "multilink"
	proto_config_add_string "max_links"
	proto_config_add_string "endpoint"
	proto_config_add_string "bundle"
	proto_config_add_string "auth"
	proto_config_add_string "sni"
	proto_config_add_boolean "insecure"
	proto_config_add_string "pin_sha256"
	proto_config_add_string "ca"
	proto_config_add_string "obfs_type"
	proto_config_add_string "obfs_password"
	proto_config_add_int "obfs_gecko_min_size"
	proto_config_add_int "obfs_gecko_max_size"
	proto_config_add_string "bandwidth_up"
	proto_config_add_string "bandwidth_down"
	proto_config_add_string "hop_interval"
	proto_config_add_boolean "fast_open"
	proto_config_add_int "data_streams"
	proto_config_add_boolean "camouflage_enabled"
	proto_config_add_string "camouflage_secret"
	proto_config_add_string "camouflage_server_ip"
	proto_config_add_string "config_file"
	available=1
	no_device=1
	# Without this netifd discards whatever proto_notify_error reports, so the
	# reasons this handler goes to the trouble of extracting -- AUTH_FAILED and
	# the rest -- would never reach ifstatus, and LuCI would show a bare "link
	# down" for every one of them. Every protocol in ppp.sh sets it.
	lasterror=1
}

hysteria_extra_servers=""
# Counted as they arrive rather than derived from the list later, because the
# list is emptied when multilink is switched off -- and an interface with extra
# servers configured but disabled is then indistinguishable at runtime from one
# with none. "Why is only one server listed" would have no answer anywhere.
hysteria_extra_count=0

hysteria_collect_extra_server() {
	# json_for_each_item passes the value first. Empty entries are what a LuCI
	# DynamicList leaves behind when a row is cleared rather than removed.
	[ -n "$1" ] || return 0
	hysteria_extra_servers="$hysteria_extra_servers $1"
	hysteria_extra_count=$((hysteria_extra_count + 1))
}

# hysteria_have_multilink reports whether this pppd was built with MP.
#
# OpenWrt ships two builds of the same source as mutually exclusive variants:
# "ppp", configured without --enable-multilink, and "ppp-multilink" with it. They
# install the same /usr/sbin/pppd, so the binary's name settles nothing -- but
# the multilink, mp and bundle options exist only inside
# "#ifdef PPP_WITH_MULTILINK", so asking pppd for its own option table is both
# cheap and exact, where inspecting the package list would be neither.
#
# "notty" is not optional. pppd looks for a device in
# tty_process_extra_options() and, with none named and stdin not a tty -- which
# is always, under netifd -- exits there with "no device specified and stdin is
# not a tty". That check is main.c:441; show-options is not consulted until :446
# and dryrun not until :486, so without "notty" neither is reached. A probe
# without it reports "pppd cannot run" on every router, takes the fail-open
# branch, and the MLPPP_UNSUPPORTED guard below never fires -- a router with
# plain "ppp" comes up silently on one link at half the throughput, which is the
# exact failure the guard exists to prevent. It also puts that option error in
# syslog at daemon.err on every ifup: ppp_option_error() calls syslog()
# unconditionally, so redirecting stderr to /dev/null suppresses only the copy
# nobody reads.
#
# "notty" makes using_pty true and returns before the device check. It allocates
# nothing: the pseudo-tty is created in connect_tty(), reached from start_link()
# long after show-options has exited.
#
# show-options rather than dryrun because dryrun prints the whole option list to
# syslog at daemon.info, while showopts() writes to stderr and exits. All that
# reaches syslog here is one "Exit." line.
hysteria_have_multilink() {
	local opts
	opts=$(/usr/sbin/pppd notty show-options 2>&1)

	# Fail open when the probe itself did not run. showopts() always prints this
	# heading -- general_options is never empty -- so its absence means pppd never
	# got that far, and that is not evidence about multilink. Refusing to bundle
	# on a pppd that can bundle is the worse error of the two: it halves the
	# throughput an operator configured, silently and permanently. Guessing
	# "capable" costs at worst one pppd option error and an exit code that
	# ppp_generic_teardown already turns into a sentence naming the real problem.
	case "$opts" in
	*"General Options:"*) ;;
	*) return 0 ;;
	esac

	# Anchored on the name column, which showopts_list() writes as
	# "    %-22s %s". Matching the bare word instead is a false positive on every
	# build, multilink or not, because master_detach is described as "Detach when
	# we're multilink master but have no link".
	printf '%s\n' "$opts" | grep -qE '^[[:space:]]+multilink[[:space:]]'
}

# hysteria_epdisc derives the endpoint discriminator every link in this bundle
# offers. The LNS decides which links belong together from the PPP username and
# this value, so all links must present the same one and it must survive a
# reboot.
#
# pppd's own default is derived from a local MAC address, which is stable and
# identical across our links -- but also identical across every other MP bundle
# on the same router, so an LNS bundling on the discriminator rather than on the
# username could merge two unrelated subscriptions. Deriving it from the
# interface and the PPP account instead keeps bundles distinct.
#
# The "local:" class prefix is not decoration. pppd parses an unprefixed value as
# a decimal class number followed by a colon, so a bare hex string is read as
# some other class with an empty value -- and every link agrees on that same
# wrong answer, which is the kind of bug that surfaces months later as "the LNS
# did not bundle us".
hysteria_epdisc() {
	local config="$1" user="$2"
	echo "local:$(printf '%s' "hysteria:$config:$user" | md5sum | cut -c1-16)"
}

# hysteria_links_stop tears down every supervisor for this interface and empties
# the claim pool.
#
# Called from teardown, and again at the top of setup: netifd can be restarted or
# killed between the two, and a supervisor left over from a previous run would
# otherwise attach a second copy of every link to the new bundle.
#
# The last thing it removes is the dial gate's wait record. A handler that waits
# removes its own on every way out it can take, and one that netifd killed
# outright cannot. netifd runs one script for an interface at a time, so no
# handler is waiting for this interface while this runs and the record can only
# be one left behind.
#
# The route pin ledgers are not in the list of files it removes. Removing a
# ledger does not remove the routes it names, and with the file gone nothing on
# the router knows that those host routes exist, so a server would stay pinned
# to a gateway that is not the current one. hysteria_pins_sweep removes the
# routes and then the ledger, and it runs before the claims are removed because
# it checks each pin against them.
#
# The sweep skips a slot that a live process still claims. At the top of setup
# every process of the generation before is gone, so that call removes the pin
# of a client that was killed outright; a client that is allowed to exit removes
# its own. From teardown the TERMs have only just been sent: the supervisors are
# still stopping their pppds and netifd has not yet been asked to stop the pppd
# of the holder, so that call removes only the pins whose owner is already dead,
# and each of those links sweeps its own slot when it stops. The sweep costs one
# failed glob when there is nothing to do.
hysteria_links_stop() {
	local config="$1"
	local pidfile pid n=1

	while [ "$n" -le "$HYSTERIA_MAX_LINKS" ]; do
		pidfile=$(hysteria_sup_pid "$config" "$n")
		if [ -f "$pidfile" ]; then
			read -r pid < "$pidfile"
			# The supervisor traps TERM and takes its pppd down with it, so there
			# is no need to hunt for the grandchild from here.
			[ -n "$pid" ] && kill -TERM "$pid" 2>/dev/null
			rm -f "$pidfile"
			# The supervisor normally takes its pppd down through its TERM trap,
			# but one killed outright never runs it, and pppd sets no
			# PR_SET_PDEATHSIG -- so an orphaned nodetach pppd would keep its
			# channel in the bundle with nothing able to reach it. linkname puts
			# its pid where we can.
			local gpid gpidfile
			for gpidfile in /var/run/pppd/ppp-hy-"$config"-*.pid; do
				[ -f "$gpidfile" ] || continue
				read -r gpid < "$gpidfile"
				[ -n "$gpid" ] && kill -TERM "$gpid" 2>/dev/null
			done
		fi
		rm -f "$(hysteria_slot_yaml "$config" "$n")" \
			"$(hysteria_slot_status "$config" "$n")" \
			"$(hysteria_slot_state "$config" "$n")" \
			"$(hysteria_slot_client "$config" "$n")" \
			"$(hysteria_slot_bytes "$config" "$n")" \
			"$(hysteria_slot_lasterr "$config" "$n")" \
			"$(hysteria_slot_backoff "$config" "$n")" \
			"$(hysteria_slot_pppdlog "$config" "$n")" \
			"$(hysteria_slot_rotate "$config" "$n")" \
			"/var/run/hysteria-$config-sup$n.pppd" \
			/var/run/hysteria-"$config"-sup"$n"-*.pppd
		n=$((n + 1))
	done
	hysteria_pins_sweep "$config"
	rm -rf "$(hysteria_claims_dir "$config")" "$(hysteria_disc_lock "$config")"
	rm -f "$(hysteria_link_env "$config")"
	# The status reader keys off this file to decide an interface exists at all,
	# so it goes with everything else it describes. Left behind by a crash it
	# would advertise a bundle whose slots have all been swept, which reads as
	# every server having failed at once rather than as nothing running.
	rm -f "$(hysteria_meta_file "$config")"
	# The gate too, and specifically here rather than only in teardown. A crash
	# leaves it behind, and a stale gate is the one piece of state that would let
	# a supervisor dial before this run's bundle exists -- the device check that
	# normally covers that is satisfied the moment the new pppd creates its unit,
	# which is before it has negotiated anything.
	rm -f "$(hysteria_gate_file "$config")"
	rm -f "/var/run/hysteria-$config-resolve.yaml" \
		"$(hysteria_discovery_file "$config")" \
		"$(hysteria_template_yaml "$config")" \
		"$(hysteria_tunnel_dns_file "$config")" \
		"$(hysteria_disc_probe_cache "$config")" \
		"$(hysteria_disc_check_file "$config")" \
		"$(hysteria_disc_rotating_file "$config")"
	rm -f "$(hysteria_dialgate_wait_file "$config")" \
		"/var/run/hysteria-mgr/$config.setup.json"
}

# The connectivity dial gate, at the one moment it can actually stop a dial.
#
# Everything else in the gate reacts to a verdict: connectivityd announces, the
# hotplug script holds or releases, the sweeper reconciles. A reaction cannot
# implement "never dial until connectivityd confirms", and no rc.d ordering fixes
# that. netifd is slot 20 and starts every autostart interface in one pass as
# soon as it runs, so the first dial has already happened before any hotplug
# consumer exists at slot 21 -- and if that dial succeeds there is no second setup
# for a late consumer to gate, while RULE 4 in the gate library rightly forbids
# touching an interface that is already up. The handler is the only thing in the
# right place at the right time, so the handler is where the wait goes.
#
# THE WAIT BLOCKS INSIDE THIS SCRIPT. netifd puts no time limit on a setup
# script: teardown_timeout is armed only on entry to S_SETUP_ABORT or
# S_TEARDOWN, and checkup_timeout only when the script exits. While the wait
# runs the state machine stays in S_SETUP, no teardown is emitted, autostart and
# the available flag stay as they are, netifd is idle for this interface and
# nothing forks. netifd runs the setup of each interface as its own process, so
# an interface that waits here delays no other. ifdown during the wait is the
# ordinary teardown.
#
# THE WAIT HAS NO LIMIT OF TIME while connectivityd is running and able to
# measure. That is the policy and not an oversight: the dial is a QUIC handshake
# over the WAN whose verdict is being waited on, so giving up after any period
# would only be dialling into a WAN that is still not working, and the flapping
# that produces is the failure this exists to prevent.
#
# IT ENDS when the governing verdict is "full", when the operator turns the gate
# off or the interface stops being one the gate applies to, and when no verdict
# can ever come -- connectivityd removed, disabled, not running, or saying that
# it cannot probe. The loop that decides all of that is hysteria_dialgate_wait
# in the gate library, which reads the configuration again every few ticks, so
# none of them needs an ifdown and ifup to take effect.
#
# WHAT THE OPERATOR SEES while this runs: ifstatus reports up:false,
# pending:true, available:true and autostart:true, with CONNECTIVITY_WAIT in
# errors[], which luci-proto-hysteria turns into a sentence. That is honest, but
# it will read as "stuck" to anybody who does not know this feature exists --
# which is why one line goes to syslog when the wait starts and one when it ends,
# and never one per tick. netifd pipes this script's output into syslog a line at
# a time prefixed with the interface name. The wait also keeps a record of
# itself for a status reader: see hysteria_dialgate_wait_file.
#
# HOW THEY GET OUT OF IT BY HAND, in the order to reach for them:
#
#   ifdown <interface>	immediate. netifd SIGTERMs this script and SIGKILLs it a
#			second later, which is the ordinary teardown path and not
#			a special case. The same happens for a netifd restart and
#			for a reload that changes this interface's configuration.
#   uci set network.<interface>.connectivity_gate=0 && uci commit network
#			the permanent answer, and the documented one. The wait
#			reads it within a few ticks and the interface dials.
#
# THE LIBRARY IS SOURCED HERE rather than at the top of this file. netifd runs
# this script afresh for every setup and every teardown, so a source at file
# scope would put the gate and the status collector it pulls in front of every
# teardown on the router as well. The guard is the same "is the function there"
# idiom the rest of the package uses, and the path stays a literal because this
# runs as root out of netifd. A library that cannot be read is no gate at all,
# and the interface dials.
#
# Before it waits, this asks the gate's front end to make sure a sweeper is
# running if any hold is recorded on the router. A sweeper that was killed is
# otherwise replaced only by the next connectivity announcement, and this is
# the one other moment the package is certain to be running. See
# hysteria_dialgate_ensure_sweeper.
hysteria_connectivity_wait() {
	local config="$1"

	command -v hysteria_dialgate_wait >/dev/null 2>&1 || {
		[ -r /usr/libexec/hysteria2-ppp-dialgatelib ] || return 0
		# shellcheck disable=SC1091
		. /usr/libexec/hysteria2-ppp-dialgatelib
	}

	hysteria_dialgate_ensure_sweeper
	hysteria_dialgate_wait "$config"
}

# hysteria_ipv6_apply turns IPv6 off for this bring-up when the link MRU gives
# an interface too small for it: <interface> <link MRU> <1 for a bundle> <the
# slot whose stored figure is the link MRU, empty when it is the configured
# one>. hysteria_ipv6_mtu_state makes the decision and leaves it in
# HYSTERIA_IPV6_STATE for the meta file and for the pppd words of the caller.
#
# Too small is not a failure of the interface. The tunnel comes up and carries
# IPv4; the link MRU is used as it is and is never raised to make room, because
# a frame above what the link carries is dropped without a message. IPv6 goes
# off in two places. The ipv6 field of the configuration object is where ppp.sh
# reads it, so ppp.sh gives pppd neither +ipv6 nor the IPv6 scripts. pppd
# negotiates IPV6CP unless it is told not to, so the caller gives it noipv6 for
# this state.
#
# The reason is said at daemon.err with the figures and where the link MRU came
# from, and netifd is given IPV6_MTU_TOO_SMALL. netifd shows that error only
# while the interface comes up: it drops the error record of an interface that
# reaches the up state. While the tunnel is up the state is in the status
# document (ipv6, ipv6_cause), in the output of hysteria-ppp-status and in the
# log line. A restart is not blocked. A stored figure is applied by a bring-up
# only: when a later session stores a wider one, the state ends at the next
# bring-up, and until then the status document has the stored figure as
# mtu_pending.
#
# The notification runs in a subshell. Each netifd function that sends one
# starts with json_init, which clears the configuration object of the shell
# that calls it, and ppp_generic_setup reads that object after this function
# returns.
hysteria_ipv6_apply() {
	local config="$1" link_mru="$2" use_mp="$3" slot="$4"
	local ipv6_opt origin server

	json_get_var ipv6_opt ipv6
	hysteria_ipv6_mtu_state "$link_mru" "$use_mp" "$ipv6_opt" || return 0
	[ "$HYSTERIA_IPV6_STATE" = too_small ] || return 0

	if [ -n "$slot" ]; then
		origin="stored by slot $slot"
		server=$(hysteria_server_of "$config" "$slot")
		[ -z "$server" ] || origin="$origin, server $server"
		origin="$origin; PPP frames are not sent as fragments on that link, so the figure is what its path carries in one datagram"
	else
		origin="configured"
	fi

	json_add_string ipv6 0
	logger -t hysteria -p daemon.err \
		"$config: IPv6 is off for this bring-up: the link MRU $link_mru gives an interface MTU of $HYSTERIA_DEV_MTU and IPv6 needs $HYSTERIA_IPV6_MIN_MTU, which is a link MRU of $HYSTERIA_IPV6_NEED. The link MRU is $origin"
	( proto_notify_error "$config" "IPV6_MTU_TOO_SMALL" )
	return 0
}

# hysteria_meta_mtu prints the lines of the meta file that say what MTU the
# interface was set up with and why: <link MRU> <configured MRU> <path of the
# operator's client configuration, empty when the handler wrote the YAML>.
#
#   mtu             the link MRU pppd is started with
#   mtu_configured  the configured MRU, which is what a learned-MTU file must
#                   name in "for"
#   mtu_slot        the slot whose stored figure is the link MRU; absent when
#                   the link MRU is the configured one
#   ipv6_mtu        ok, too_small or off, as hysteria_ipv6_mtu_state gave it;
#                   absent when it gave no answer
#   ipv6_need       the link MRU that IPv6 needs; present with ipv6_mtu
#   config_file     the operator's client configuration; a status reader needs
#                   it to make the key of the learned-MTU file
#
# A line whose value is not known is left out, and a reader takes an absent
# line as not known.
hysteria_meta_mtu() {
	echo "mtu=$1"
	echo "mtu_configured=$2"
	if [ -n "$HYSTERIA_LEARNED_SLOT" ]; then
		echo "mtu_slot=$HYSTERIA_LEARNED_SLOT"
	fi
	if [ -n "$HYSTERIA_IPV6_STATE" ]; then
		echo "ipv6_mtu=$HYSTERIA_IPV6_STATE"
		echo "ipv6_need=$HYSTERIA_IPV6_NEED"
	fi
	if [ -n "$3" ]; then
		echo "config_file=$3"
	fi
	return 0
}

# hysteria_meta_route_pin prints the line of the meta file that says whether
# setup gives the clients of this interface a route pin: <1 or 0>.
#
#   route_pin   1 when the clients get HYSTERIA_PPP_ROUTE and pin a host route
#               to the server they dial, 0 when option nohostroute of the
#               interface turns the pin off
#
# A status reader takes an absent line, and a value that is not 1 or 0, as not
# known.
hysteria_meta_route_pin() {
	echo "route_pin=$1"
}

# hysteria_pty_mtu_env echoes the part of the pty command of a single-server
# interface that lets its client record a link MRU: <learned-MTU file> <client
# configuration>. It is two assignments and a space after them, or nothing when
# hysteria_mtu_key cannot make a key from the configuration.
#
# The key is not in the text. Every word that pppd is given is readable from ps
# by every user on the router, and the key is a digest of the file that holds
# the credentials. The text holds the command of hysteria_mtu_key instead, and
# the shell that pppd starts for the pty runs it. The client refuses a value
# that is not 16 hexadecimal digits, so a file that cannot be read at that
# moment gives no record.
#
# The paths are in single quotes for that shell, as the other paths of the pty
# command are.
hysteria_pty_mtu_env() {
	hysteria_mtu_key "$2" >/dev/null || return 0
	printf "HYSTERIA_PPP_MTU='%s' HYSTERIA_PPP_MTU_KEY=\"\$(md5sum 2>/dev/null < '%s' | cut -c1-16)\" " "$1" "$2"
}

# proto_hysteria_setup brings the interface up: it checks the configuration,
# waits at the connectivity dial gate, writes one client configuration for each
# slot, and starts pppd with the link MRU and, for a bundle, one supervisor for
# each server.
#
# The status file is removed before any path that can return, which includes
# the returns of the configuration checks and a teardown that interrupts the
# wait. The wait comes after every check that reads the configuration and
# changes nothing, so an interface that cannot dial whatever the WAN does says
# so at once with its own error. It comes before anything that this function
# would have to undo: no supervisor is stopped, only the stale status file is
# removed and no lock is held, so a SIGTERM during the wait leaves the
# interface as it was found and ifdown during a wait is the ordinary teardown.
# hysteria_links_stop runs after the wait, because a supervisor that outlived
# netifd would attach a duplicate of every link to the bundle that this run
# builds.
#
# set -f is in force for the word list of the server loop only. set +f is the
# first command of the loop body, because the word list is expanded once before
# the first iteration and the body is the one place from which no path, the
# "return 1" included, leaves with the flag set. The set +f after the loop is
# for a word list that is empty, which a server option of only whitespace
# gives. With the flag left set, a later glob would evaluate to its own text,
# and hysteria_links_stop relies on a glob.
#
# The link MRU is what pppd is started with. The configured figure is an
# estimate: 1390 is what a 1500-octet Ethernet path leaves after QUIC, and
# nothing here measures the path to the servers. At every session-up each
# client records the link MRU that its session supports, and that record is the
# only way the figure can reach a pppd that is the parent of the client and
# fixed its MRU before the client existed. The record is written also when the
# figure equals the configured one and is removed when the server reports none,
# so a path that widens gives a wider figure at the next bring-up. The record
# is read after the server loop, because it counts only when it carries the key
# of the client configuration that its slot has at that moment, and the loop
# writes those files. hysteria_mtu_sweep runs first and removes the records of
# another configuration and of slots that this one does not have. $mtu stays as
# configured and goes into the client YAML: the client offers the configured
# ceiling each time, so a path that widens is measured as wider, while the
# learned figure as the offer would make each session confirm the figure of the
# one before it and never climb. The link MRU is never above the configured
# figure and nothing after that point raises it. When it gives an interface too
# small for IPv6, IPv6 is off for this bring-up and the tunnel still comes up:
# see hysteria_ipv6_apply.
#
# Whether the installed pppd can join a bundle is not probed. The pppd of a
# member reports a refused join on its own stdout, which this handler never
# sees; the supervisor of the member keeps that output and reports
# MLPPP_JOIN_REFUSED.
#
# For a bundle the pppd options are in a file that is made private before
# anything is written to it, because the bundle name and the endpoint are the
# operator's. They are in a file because netifd gives the whole invocation to
# pppd through one ubus command line that has a length limit: as argv words the
# options are at that limit, a few more characters from pppd_options truncate
# the ubus argument, ubus prints its usage, proto_run_command fails and netifd
# tears the interface down and tries again without end. The bundle MTU is the
# link MRU less HYSTERIA_MP_OVERHEAD. For one server both mtu and mru are given
# as words, because ppp.sh builds its own from the configured value and the
# stored figure must be the later setting of each.
#
# The clients of the interface pin a host route to the server that they dial,
# through the next hop of the WAN, so that the packets of the router itself to
# a concentrator are never given to the tunnel that carries them. A packet that
# the router originates has no inbound interface, so the policy rules of
# CLAT-SPLIT-ROUTING.md do not see it and only the main table chooses its path;
# when the default route of this interface is the better one there, the tunnel
# tries to reach its server through itself. The pin is on unless option
# nohostroute turns it off. The option is read from UCI with config_get and is
# not declared with proto_config_add_string: netifd keeps the parameter list of
# a protocol from the one dump it does at startup and drops each option that is
# not in the list, so a declared option has no effect until netifd is
# restarted, and this option is needed exactly when a restart of the network is
# not acceptable. The connectivity dial gate reads its setting the same way for
# the same reason. The read is in a subshell, so that the state of config_load,
# its section list and its callbacks, does not reach the rest of setup, which
# runs with the JSON state of netifd.
#
# The setting reaches each client in its own way. With one server the pty
# command gets HYSTERIA_PPP_ROUTE with the ledger path of slot 1 and a space
# after it, or nothing when the pin is off. That command line has room for it:
# its pppd words are those of ppp.sh plus mtu and mru, and the invocation that
# can reach the length limit is that of the bundle, whose options are in the
# file. For a bundle the dialer gets HY_ROUTE_PIN, which is the setting and not
# a path, because the dialer does not know its slot until it claims one and
# there is one ledger for each slot. The members get the same HY_ROUTE_PIN from
# the link env file and do not derive it, so the holder and every member give
# the same answer: with only some links pinned, the interface comes up and then
# loses the links whose server is reached through the tunnel.
#
# The mtu line of the meta file is the link MRU, because the configured ceiling
# is an MTU that no packet on the interface is built to and the mtu line is the
# figure an operator compares when the link drops large packets.
# hysteria_meta_mtu gives the configured figure and the IPv6 state lines of
# their own. Without the redirect of fd 2 in the pty command, pppd reports
# "LCP: timeout sending Config-Requests" and the account that the client gives
# of why it could not reach the server is lost. HYSTERIA_PPP_MTU and
# HYSTERIA_PPP_MTU_KEY are given together or not at all: the client records a
# link MRU only with the key of its configuration and the reader accepts the
# record only with that key. A configuration whose key cannot be made gets
# neither, and nothing is recorded. See hysteria_pty_mtu_env for how the key
# reaches the client.
# hysteria_pre_derive_psk computes the Argon2id PSK once during setup rather
# than letting every link process allocate a 16 MiB Argon2id working block
# simultaneously. Credentials travel on stdin (never argv). Fails softly so
# older binaries or unit-test stand-ins fall back to client-side derivation.
hysteria_pre_derive_psk() {
	local cred="$1" out
	[ -n "$cred" ] || return 1
	out=$(printf '%s' "$cred" | /usr/bin/hysteria2-ppp derive-psk 2>/dev/null) || return 1
	case "$out" in
	"" | *[!A-Za-z0-9+/=]*) return 1 ;;
	esac
	[ "${#out}" -ge 40 ] || return 1
	printf '%s\n' "$out"
}

hysteria_mgr_running() {
	[ -z "${HYSTERIA_TEST_RUN_DIR:-}" ] &&
		command -v ubus >/dev/null 2>&1 &&
		command -v jsonfilter >/dev/null 2>&1 &&
		ubus list hysteria.mgr >/dev/null 2>&1
}

_hysteria_mgr_register_json() {
	json_init
	json_add_string interface "$config"
	json_add_string device "$pppname"
	json_add_boolean multilink "$use_mp"
	json_add_int max_links "$active_limit"
	json_add_int servers_ignored "${hysteria_extra_count:-0}"
	[ -n "$bundle" ] && json_add_string bundle "$bundle"
	[ -n "$endpoint" ] && json_add_string endpoint "$endpoint"
	if [ "$use_mp" = 1 ] && [ -n "$bundle_mtu" ]; then
		json_add_int mtu "$bundle_mtu"
	else
		json_add_int mtu "$link_mru"
	fi
	json_add_int link_mru "$link_mru"
	json_add_int mtu_configured "$mtu"
	[ -n "$HYSTERIA_LEARNED_SLOT" ] && json_add_int mtu_slot "$HYSTERIA_LEARNED_SLOT"
	if [ -n "$HYSTERIA_LEARNED_SLOT" ]; then
		local m_srv
		m_srv=$(hysteria_server_of "$config" "$HYSTERIA_LEARNED_SLOT")
		[ -n "$m_srv" ] && json_add_string mtu_server "$m_srv"
	fi
	case "$HYSTERIA_IPV6_STATE" in
	ok) json_add_string ipv6 "ok" ;;
	off) json_add_string ipv6 "off" ;;
	too_small)
		json_add_string ipv6 "mtu_too_small"
		if [ -n "$HYSTERIA_LEARNED_SLOT" ]; then
			json_add_string ipv6_cause "slot"
		else
			json_add_string ipv6_cause "configured"
		fi
		[ -n "$HYSTERIA_IPV6_NEED" ] && json_add_int ipv6_need "$HYSTERIA_IPV6_NEED"
		;;
	esac
	json_add_boolean route_pin "$route_pin"
	json_add_boolean dns_discovery "${dns_discovery:-0}"
	json_add_string config_digest "$cfg_digest"
	json_add_string username "${username:-}"
	json_add_string password "${password:-}"
	json_add_int lcp_interval "${interval:-5}"
	json_add_int lcp_failure "${lcp_failure:-0}"
	json_add_string pppd_options "${pppd_options:-}"
	[ -f "$(hysteria_template_yaml "$config")" ] &&
		json_add_string template_yaml "$(hysteria_template_yaml "$config")"
	json_add_string dns_server "${dns_server:-}"
	json_add_string port_hop_range "${disc_hop:-}"
	json_add_boolean explicit_sni "$([ -n "$sni" ] && echo 1 || echo 0)"
	json_add_string transport_mode "${transport_mode:-udp}"
	json_add_string faketcp_port "${faketcp_port:-}"
	json_add_string tcp_probe_port "${eff_ft_port:-}"
	json_add_string faketcp_sni "${faketcp_sni:-}"
	json_add_string faketcp_secret "${faketcp_secret:-}"

	json_add_array disc_entries
	if [ -n "${disc_entries:-}" ]; then
		local IFS_SAVE="$IFS" de
		IFS='
'
		set -f
		for de in $disc_entries; do
			set +f
			[ -n "$de" ] && json_add_string "" "$de"
		done
		set +f
		IFS="$IFS_SAVE"
	fi
	json_close_array

	json_add_array servers
	local si=1 sy ss so st
	while [ "$si" -le "$slot_count" ]; do
		sy=$(hysteria_slot_yaml "$config" "$si")
		[ -n "$config_file" ] && [ "$si" = 1 ] && sy="$config_file"
		ss=$(hysteria_server_of "$config" "$si")
		[ -z "$ss" ] && [ -n "$config_file" ] && ss=$(sed -n "s/^server: //p" "$config_file" 2>/dev/null | tr -d "'\"")
		so=$(hysteria_origin_of "$config" "$si")
		st=$(hysteria_transport_of "$config" "$si")
		json_add_object ""
		json_add_string server "${ss:-}"
		json_add_string origin "${so:-}"
		json_add_string transport "${st:-}"
		json_add_string yaml "${sy:-}"
		json_close_object
		si=$((si + 1))
	done
	json_close_array

	json_dump
}

hysteria_mgr_register() {
	local mgrdir="/var/run/hysteria-mgr" setupfile res
	( umask 077; mkdir -p "$mgrdir" ) 2>/dev/null || return 1
	chmod 700 "$mgrdir" 2>/dev/null || true
	setupfile="$mgrdir/$config.setup.json"
	# OPSEC: write credentials/setup payload to a mode-600 file inside the 0700
	# manager directory so passwords and secrets never appear in ps / ubus argv.
	if ! hysteria_private_file "$setupfile"; then
		return 1
	fi
	# Run in a subshell: _hysteria_mgr_register_json calls json_init, which
	# would otherwise wipe netifd's config JSON right before ppp_generic_setup.
	if ! ( _hysteria_mgr_register_json ) >> "$setupfile"; then
		rm -f "$setupfile"
		return 1
	fi
	res=$(ubus call hysteria.mgr iface_setup "{\"interface\":\"$config\"}" 2>/dev/null) || {
		rm -f "$setupfile"
		return 1
	}
	rm -f "$setupfile"
	[ "$(printf '%s' "$res" | jsonfilter -q -e '@.ok')" = "true" ]
}

_hysteria_mgr_holder_down_json() {
	json_init
	json_add_string interface "$config"
	if [ -n "${ERROR:-}" ]; then
		case "$ERROR" in
		*[!0-9]*) ;;
		*) json_add_int error "$ERROR" ;;
		esac
	fi
	json_add_boolean user_stop "${HY_USER_STOP:-0}"
	[ -n "${reason:-}" ] && json_add_string reason "$reason"
	[ -n "${detail:-}" ] && json_add_string detail "$detail"
	json_dump
}

hysteria_mgr_holder_down() {
	local payload
	payload=$(_hysteria_mgr_holder_down_json)
	ubus call hysteria.mgr holder_down "$payload" >/dev/null 2>&1 || true
}

proto_hysteria_setup() {
	local config="$1"

	local statusfile="/var/run/hysteria-$config.status"

	# Cleared before any path that can return, so a reason left behind by a run
	# that was killed before teardown cannot be read back as this run's verdict
	# and block a restart that would have succeeded.
	rm -f "$statusfile"

	local server auth sni insecure pin_sha256 ca obfs_type obfs_password
	local obfs_gecko_min_size obfs_gecko_max_size
	local bandwidth_up bandwidth_down hop_interval fast_open data_streams
	local dns_discovery dns_server port_hop_enabled port_hop_range
	local transport faketcp_port faketcp_sni faketcp_secret
	local camouflage_enabled camouflage_secret camouflage_server_ip config_file
	local multilink max_links endpoint bundle username password keepalive pppd_options
	json_get_vars server auth sni insecure pin_sha256 ca obfs_type obfs_password \
		obfs_gecko_min_size obfs_gecko_max_size \
		bandwidth_up bandwidth_down hop_interval fast_open data_streams \
		dns_discovery dns_server port_hop_enabled port_hop_range \
		transport faketcp_port faketcp_sni faketcp_secret \
		camouflage_enabled camouflage_secret camouflage_server_ip config_file \
		multilink max_links endpoint bundle username password keepalive pppd_options

	# Fall back to direct UCI lookup when netifd has not yet been restarted to
	# pick up the new proto_config_add_* declarations.
	[ -n "$dns_discovery" ] || dns_discovery=$( { config_load network && config_get "$config" dns_discovery; } 2>/dev/null )
	[ -n "$dns_server" ] || dns_server=$( { config_load network && config_get "$config" dns_server; } 2>/dev/null )
	[ -n "$port_hop_enabled" ] || port_hop_enabled=$( { config_load network && config_get "$config" port_hop_enabled; } 2>/dev/null )
	[ -n "$port_hop_range" ] || port_hop_range=$( { config_load network && config_get "$config" port_hop_range; } 2>/dev/null )
	[ -n "$transport" ] || transport=$( { config_load network && config_get "$config" transport; } 2>/dev/null )
	[ -n "$faketcp_port" ] || faketcp_port=$( { config_load network && config_get "$config" faketcp_port; } 2>/dev/null )
	[ -n "$faketcp_sni" ] || faketcp_sni=$( { config_load network && config_get "$config" faketcp_sni; } 2>/dev/null )
	[ -n "$faketcp_secret" ] || faketcp_secret=$( { config_load network && config_get "$config" faketcp_secret; } 2>/dev/null )
	[ -n "$max_links" ] || max_links=$( { config_load network && config_get "$config" max_links; } 2>/dev/null )
	[ -n "$bandwidth_up" ] || bandwidth_up=$( { config_load network && config_get "$config" bandwidth_up; } 2>/dev/null )
	[ -n "$bandwidth_down" ] || bandwidth_down=$( { config_load network && config_get "$config" bandwidth_down; } 2>/dev/null )

	local HY_TRANSPORT_MODE="" transport_mode="udp"
	if hysteria_normalize_transport "$transport"; then
		transport_mode="$HY_TRANSPORT_MODE"
	fi

	hysteria_extra_servers=""
	hysteria_extra_count=0
	json_for_each_item hysteria_collect_extra_server extra_server
	local configured_extra_servers="$hysteria_extra_servers"

	# "auto" is the default and means "bundle if there is anything to bundle".
	# Setting it to 0 keeps extra servers in the configuration without using them,
	# which is how an operator tests one concentrator at a time.
	[ -n "$multilink" ] || multilink=auto
	local use_mp=0
	case "$multilink" in
	0 | no | off | false)
		[ -n "$hysteria_extra_servers" ] && \
			echo "hysteria: multilink disabled, ignoring extra_server" >&2
		hysteria_extra_servers=""
		;;
	1 | yes | on | true)
		use_mp=1
		;;
	*)
		[ -n "$hysteria_extra_servers" ] && use_mp=1
		;;
	esac

	if { [ "$dns_discovery" = 1 ] || [ "$transport_mode" != "udp" ]; } && [ -n "$config_file" ]; then
		proto_notify_error "$config" "MLPPP_CONFIG_FILE_CONFLICT"
		proto_block_restart "$config"
		return 1
	fi

	if [ "$use_mp" = 1 ]; then
		# A bundle also needs a pppd that can actually be joined, which is not the
		# same as one built with multilink and is not checked here.
		#
		# OpenWrt's own 321-multilink_support_custom_iface_names.patch makes the
		# member-side lookup in mp_join_bundle() require an "IFUNIT=" field in the
		# holder's database record, and guards the only code that writes it with
		# "#ifdef USE_TDB" -- a macro pppd renamed to PPP_WITH_TDB in 2.5.0. On
		# every OpenWrt carrying pppd 2.5 or later the writer is compiled out while
		# the reader still demands it, so no member can ever join and each dies one
		# line after a successful CHAP with
		#
		#	Couldn't create ppp interface <iface>: File exists
		#
		# That is an upstream OpenWrt bug, not something this handler can route
		# around from the command line: "set FOO=bar" populates userenv_list, and
		# only script_env reaches the record. Multilink here therefore requires a
		# pppd with that ifdef corrected -- see the ppp-multilink package built
		# alongside luci-proto-hysteria.
		#
		# Deliberately not probed. The failure is invisible to this process (pppd
		# writes that line to stdout, which only its supervisor reads) and the only
		# static test -- looking for the bare "IFUNIT" string in the binary --
		# reports a false negative on an unpatched upstream pppd, where multilink
		# works correctly through the older UNIT= lookup. Refusing to bundle on a
		# system that does not have the bug is worse than the bug.
		#
		# Refusing below rather than quietly dropping to a single link. A second
		# concentrator that is configured but unused looks exactly like a working
		# bundle from every status page, and the only symptom is half the
		# throughput the operator expected.
		if ! hysteria_have_multilink; then
			proto_notify_error "$config" "MLPPP_UNSUPPORTED"
			proto_block_restart "$config"
			return 1
		fi
		if [ -n "$config_file" ]; then
			# The links differ only in server address, and that address lives in
			# the generated YAML. A file supplied verbatim names one server, and it
			# cannot be reused for the others without rewriting the operator's file.
			proto_notify_error "$config" "MLPPP_CONFIG_FILE_CONFLICT"
			proto_block_restart "$config"
			return 1
		fi
		if [ -n "$data_streams" ] && [ "$data_streams" -gt 0 ] 2>/dev/null; then
			# Reliable streams and MP reassembly work against each other. The
			# receiver's budget is counted in fragments, not time: at 128 queued it
			# gives up on the hole and advances, so a retransmission arriving an
			# RTT later is discarded as already-past -- having stalled every other
			# link's fragments behind it in the meantime. A lost datagram costs one
			# packet; a stalled stream costs the whole bundle. It is also pointless
			# here, because once MRRU is negotiated every data frame carries
			# protocol 0x003D and the client's flow hash sends them all to one
			# stream regardless.
			proto_notify_error "$config" "MLPPP_DATASTREAMS_CONFLICT"
			proto_block_restart "$config"
			return 1
		fi
	fi

	if [ -n "$config_file" ]; then
		if [ ! -f "$config_file" ]; then
			proto_notify_error "$config" "CONFIG_FILE_MISSING"
			proto_block_restart "$config"
			return 1
		fi
	else
		if [ -z "$server" ]; then
			proto_notify_error "$config" "MISSING_SERVER"
			proto_block_restart "$config"
			return 1
		fi
		local reason
		if ! reason=$(hysteria_validate); then
			proto_notify_error "$config" "$reason"
			proto_block_restart "$config"
			return 1
		fi
	fi

	hysteria_connectivity_wait "$config"

	hysteria_links_stop "$config"

	# pppd defaults to an MTU of 1500 when the config does not name one, and this
	# transport cannot carry that: a QUIC datagram is capped at 1452 octets, less
	# 21 for path-MTU discovery's convergence margin, less the 37 quic-go reserves
	# per packet and the 4-octet PPP header, which leaves 1390. Left at 1500 a
	# default install comes up and then silently drops every full-size packet.
	#
	# 37 and not the 28 octets a QUIC datagram packet actually spends on headers.
	# quic-go refuses a datagram against its own estimate, which assumes the
	# maximum connection ID length rather than the one in use, and that estimate is
	# what a frame has to fit; see quicDatagramReserve in extras/pppbridge/mtu.go.
	#
	# ppp_generic_setup only reads mtu from the config when it is not already set,
	# so unlike pppname this can be a plain variable.
	local mtu
	json_get_var mtu mtu
	[ -n "$mtu" ] || mtu=1390

	local link_limit
	link_limit=$(hysteria_effective_max_links "$max_links")

	# Derive the Argon2id PSK once during setup so every link process receives
	# the pre-derived base64 secret in its mode-600 YAML and skips allocating a
	# 16 MiB Argon2id working block at startup.
	if [ -z "$config_file" ] && [ -n "$auth" ]; then
		local derived_psk=""
		if [ "$camouflage_enabled" = 1 ] && [ -z "$camouflage_secret" ]; then
			if derived_psk=$(hysteria_pre_derive_psk "$auth"); then
				camouflage_secret="$derived_psk"
			fi
		elif [ "$camouflage_enabled" != 1 ] && [ "$transport_mode" != "udp" ] &&
			[ -n "$faketcp_sni" ] && [ -z "$faketcp_secret" ]; then
			if derived_psk=$(hysteria_pre_derive_psk "$auth"); then
				faketcp_secret="$derived_psk"
			fi
		fi
	fi

	local cfg_digest=""
	cfg_digest=$(printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
		"$server" "$configured_extra_servers" "${dns_discovery:-0}" "${dns_server:-}" \
		"$transport_mode" "${port_hop_range:-}" "${multilink:-auto}" "${max_links:-}" \
		| md5sum 2>/dev/null | cut -c1-16)

	local cfgfile slot_count=1 active_limit=1 capped=0
	local disc_entries="" disc_hop="" eff_ft_port=""

	if [ -n "$config_file" ]; then
		cfgfile="$config_file"
		active_limit=1
	elif [ "$dns_discovery" = 1 ]; then
		local resolve_cfg="/var/run/hysteria-$config-resolve.yaml"
		local resolved_out="" resolve_rc=0 n=1 total_discovered=0
		local disc_addr disc_origin tab_char disc_key=""
		local ft_addr="" ft_strip_hop=0
		tab_char=$(printf '\t')
		[ "$port_hop_enabled" = 1 ] && disc_hop="$port_hop_range"
		[ "$transport_mode" != "udp" ] && eff_ft_port=$(hysteria_faketcp_probe_port "$server")

		if ! hysteria_write_config "$resolve_cfg" "127.0.0.1:443"; then
			proto_notify_error "$config" "CONFIG_WRITE_FAILED"
			proto_block_restart "$config"
			return 1
		fi

		set -- -c "$resolve_cfg" resolve-servers --max "$HYSTERIA_MAX_LINKS" --probe
		[ -n "$dns_server" ] && set -- "$@" --dns-server "$dns_server"
		[ "$port_hop_enabled" = 1 ] && set -- "$@" --port-hop "$port_hop_range"
		[ "$transport_mode" != "udp" ] && set -- "$@" --tcp-probe "$eff_ft_port"
		set -- "$@" --

		set -f
		if [ "$multilink" = 0 ] || [ "$multilink" = no ] || [ "$multilink" = off ] || [ "$multilink" = false ]; then
			for srv in $server $configured_extra_servers; do
				set -- "$@" "$srv"
				disc_entries="${disc_entries:+$disc_entries
}$srv"
			done
		else
			for srv in $server $hysteria_extra_servers; do
				set -- "$@" "$srv"
				disc_entries="${disc_entries:+$disc_entries
}$srv"
			done
		fi
		set +f

		disc_key=$(hysteria_disc_key "$disc_entries" "$dns_server" "$disc_hop" "$multilink" 2>/dev/null || true)

		# When hysteria-mgr already holds an in-progress pass for this config
		# (e.g. walking slot 1 -> 2 -> 3 -> 4 after dial failures), reuse the
		# cached resolved list instead of re-running WAN DNS SD on every slot.
		local mgr_reuse=""
		if hysteria_mgr_running && [ -n "$disc_key" ]; then
			mgr_reuse=$(ubus call hysteria.mgr can_reuse \
				"{\"interface\":\"$config\",\"config_digest\":\"$cfg_digest\"}" 2>/dev/null \
				| jsonfilter -q -e '@.reuse')
		fi

		if [ "$mgr_reuse" = "true" ] && resolved_out=$(hysteria_resolved_cache_read "$config" "$disc_key"); then
			resolve_rc=0
		else
			resolved_out=$(/usr/bin/hysteria2-ppp "$@" 2>/dev/null) || resolve_rc=$?
		fi

		if [ "$resolve_rc" -eq 0 ] && [ -n "$resolved_out" ]; then
			[ -n "$disc_key" ] && hysteria_resolved_cache_write "$config" "$disc_key" "$resolved_out"
		elif [ -n "$disc_key" ] && resolved_out=$(hysteria_resolved_cache_read "$config" "$disc_key"); then
			logger -t hysteria -p daemon.warn \
				"$config: DNS service discovery failed, reusing cached server addresses"
		else
			rm -f "$resolve_cfg"
			hysteria_iferr_write "$config" "DNS_RESOLVE_FAILED"
			( proto_notify_error "$config" "DNS_RESOLVE_FAILED" )
			[ "$HYSTERIA_NO_RESOLVE_SLEEP" = 1 ] || sleep 5
			return 1
		fi

		local mp_off=0
		case "$multilink" in
		0 | no | off | false) mp_off=1 ;;
		esac

		while IFS="$tab_char" read -r disc_addr disc_origin; do
			[ -n "$disc_addr" ] || continue
			total_discovered=$((total_discovered + 1))
			if [ "$mp_off" = 1 ]; then
				[ "$n" -eq 1 ] || continue
			fi
			if [ "$n" -gt "$HYSTERIA_MAX_LINKS" ]; then
				capped=1
				continue
			fi

			if [ "$transport_mode" = "udp" ]; then
				if ! hysteria_write_config "$(hysteria_slot_yaml "$config" "$n")" "$disc_addr" "$disc_origin"; then
					rm -f "$resolve_cfg"
					proto_notify_error "$config" "CONFIG_WRITE_FAILED"
					proto_block_restart "$config"
					return 1
				fi
				n=$((n + 1))
			elif [ "$transport_mode" = "faketcp" ]; then
				ft_addr="$disc_addr"
				ft_strip_hop=0
				if [ -n "$faketcp_port" ]; then
					ft_addr=$(hysteria_replace_server_port "$disc_addr" "$faketcp_port")
					ft_strip_hop=1
				fi
				if ! hysteria_write_config "$(hysteria_slot_yaml "$config" "$n")" \
					"$ft_addr" "$disc_origin" "faketcp" "$ft_strip_hop"; then
					rm -f "$resolve_cfg"
					proto_notify_error "$config" "CONFIG_WRITE_FAILED"
					proto_block_restart "$config"
					return 1
				fi
				n=$((n + 1))
			else
				# Dual mode: interleave UDP + Fake-TCP per node (IPv4 and IPv6)
				# so both transports share the candidate rotation pool evenly.
				if ! hysteria_write_config "$(hysteria_slot_yaml "$config" "$n")" \
					"$disc_addr" "$disc_origin" "udp"; then
					rm -f "$resolve_cfg"
					proto_notify_error "$config" "CONFIG_WRITE_FAILED"
					proto_block_restart "$config"
					return 1
				fi
				n=$((n + 1))
				if [ "$mp_off" = 0 ]; then
					if [ "$n" -le "$HYSTERIA_MAX_LINKS" ]; then
						ft_addr="$disc_addr"
						ft_strip_hop=0
						if [ -n "$faketcp_port" ]; then
							ft_addr=$(hysteria_replace_server_port "$disc_addr" "$faketcp_port")
							ft_strip_hop=1
						fi
						if ! hysteria_write_config "$(hysteria_slot_yaml "$config" "$n")" \
							"$ft_addr" "$disc_origin" "faketcp" "$ft_strip_hop"; then
							rm -f "$resolve_cfg"
							proto_notify_error "$config" "CONFIG_WRITE_FAILED"
							proto_block_restart "$config"
							return 1
						fi
						n=$((n + 1))
					else
						capped=1
					fi
				fi
			fi
		done <<EOF
$resolved_out
EOF
		slot_count=$((n - 1))
		active_limit="$link_limit"
		[ "$active_limit" -gt "$slot_count" ] && active_limit="$slot_count"
		if [ "$slot_count" -gt "$active_limit" ]; then
			logger -t hysteria -p daemon.notice \
				"$config: keeping all $slot_count discovered LAC slots in rotation pool with at most $active_limit concurrent links (max_links=${max_links:-auto})"
		elif [ "$capped" = 1 ]; then
			logger -t hysteria -p daemon.notice \
				"$config: capped discovered LAC pool at $HYSTERIA_MAX_LINKS slots"
		fi
		if [ "$slot_count" -lt 1 ]; then
			rm -f "$resolve_cfg"
			hysteria_iferr_write "$config" "DNS_RESOLVE_FAILED"
			( proto_notify_error "$config" "DNS_RESOLVE_FAILED" )
			[ "$HYSTERIA_NO_RESOLVE_SLEEP" = 1 ] || sleep 5
			return 1
		fi

		case "$multilink" in
		0 | no | off | false)
			use_mp=0
			active_limit=1
			hysteria_extra_count=$((total_discovered - 1))
			;;
		1 | yes | on | true)
			use_mp=1
			;;
		*)
			if [ "$active_limit" -gt 1 ] && [ "$slot_count" -gt 1 ]; then
				use_mp=1
			else
				use_mp=0
			fi
			;;
		esac

		if [ "$use_mp" = 1 ]; then
			if ! hysteria_have_multilink; then
				rm -f "$resolve_cfg"
				proto_notify_error "$config" "MLPPP_UNSUPPORTED"
				proto_block_restart "$config"
				return 1
			fi
			if [ -n "$data_streams" ] && [ "$data_streams" -gt 0 ] 2>/dev/null; then
				rm -f "$resolve_cfg"
				proto_notify_error "$config" "MLPPP_DATASTREAMS_CONFLICT"
				proto_block_restart "$config"
				return 1
			fi
			# Keep the template YAML and discovery spec for in-tunnel DNS
			# refresh and rolling rotation while the bundle is running.
			local disc_file disc_tpl disc_explicit_sni=0 disc_now
			[ -n "$sni" ] && disc_explicit_sni=1
			disc_tpl=$(hysteria_template_yaml "$config")
			if mv -f "$resolve_cfg" "$disc_tpl" 2>/dev/null; then
				disc_file=$(hysteria_discovery_file "$config")
				if hysteria_private_file "$disc_file"; then
					{
						hysteria_env_line HY_DISC_KEY "$disc_key"
						hysteria_env_line HY_DISC_DNS_SERVER "$dns_server"
						hysteria_env_line HY_DISC_PORT_HOP "$disc_hop"
						hysteria_env_line HY_DISC_EXPLICIT_SNI "$disc_explicit_sni"
						hysteria_env_line HY_DISC_ENTRIES "$disc_entries"
						hysteria_env_line HY_DISC_MAX "$HYSTERIA_MAX_LINKS"
						if [ "$transport_mode" != "udp" ]; then
							hysteria_env_line HY_DISC_TRANSPORT "$transport_mode"
							hysteria_env_line HY_DISC_FAKETCP_PORT "$faketcp_port"
							hysteria_env_line HY_DISC_TCP_PROBE_PORT "$eff_ft_port"
							hysteria_env_line HY_DISC_FAKETCP_SNI "$faketcp_sni"
							hysteria_env_line HY_DISC_FAKETCP_SECRET "$faketcp_secret"
						fi
					} >> "$disc_file"
					disc_now=$(hysteria_uptime 2>/dev/null || echo 0)
					case "$disc_now" in
					"" | *[!0-9]*) disc_now=0 ;;
					esac
					hysteria_disc_check_schedule "$config" "$((disc_now + HYSTERIA_DISC_CHECK_INTERVAL))"
				else
					rm -f "$disc_tpl"
				fi
			else
				rm -f "$resolve_cfg"
			fi
		elif hysteria_mgr_running; then
			mv -f "$resolve_cfg" "$(hysteria_template_yaml "$config")" 2>/dev/null || rm -f "$resolve_cfg"
		else
			rm -f "$resolve_cfg"
		fi
		cfgfile=$(hysteria_slot_yaml "$config" 1)
	else
		# One YAML per slot. Slot numbers are positions in the pool, not a
		# ranking: which slot a given pppd dials is decided at dial time.
		local n=1 srv dial_srv ft_addr ft_strip_hop=0 mp_off=0
		case "$multilink" in
		0 | no | off | false) mp_off=1 ;;
		esac
		# An IPv6 literal is written [2001:db8::1]:443, and [...] is a glob pattern.
		set -f
		for srv in $server $hysteria_extra_servers; do
			set +f
			if [ "$n" -gt "$link_limit" ]; then
				capped=1
				break
			fi
			dial_srv="$srv"
			if [ "$port_hop_enabled" = 1 ]; then
				dial_srv=$(hysteria_replace_server_port "$srv" "$port_hop_range")
			fi
			if [ "$transport_mode" = "udp" ]; then
				if ! hysteria_write_config "$(hysteria_slot_yaml "$config" "$n")" "$dial_srv"; then
					proto_notify_error "$config" "CONFIG_WRITE_FAILED"
					proto_block_restart "$config"
					return 1
				fi
				n=$((n + 1))
			elif [ "$transport_mode" = "faketcp" ]; then
				ft_addr="$dial_srv"
				ft_strip_hop=0
				if [ -n "$faketcp_port" ]; then
					ft_addr=$(hysteria_replace_server_port "$srv" "$faketcp_port")
					ft_strip_hop=1
				fi
				if ! hysteria_write_config "$(hysteria_slot_yaml "$config" "$n")" \
					"$ft_addr" "" "faketcp" "$ft_strip_hop"; then
					proto_notify_error "$config" "CONFIG_WRITE_FAILED"
					proto_block_restart "$config"
					return 1
				fi
				n=$((n + 1))
			else
				if ! hysteria_write_config "$(hysteria_slot_yaml "$config" "$n")" "$dial_srv" "" "udp"; then
					proto_notify_error "$config" "CONFIG_WRITE_FAILED"
					proto_block_restart "$config"
					return 1
				fi
				n=$((n + 1))
				if [ "$mp_off" = 0 ]; then
					if [ "$n" -le "$link_limit" ]; then
						ft_addr="$dial_srv"
						ft_strip_hop=0
						if [ -n "$faketcp_port" ]; then
							ft_addr=$(hysteria_replace_server_port "$srv" "$faketcp_port")
							ft_strip_hop=1
						fi
						if ! hysteria_write_config "$(hysteria_slot_yaml "$config" "$n")" \
							"$ft_addr" "" "faketcp" "$ft_strip_hop"; then
							proto_notify_error "$config" "CONFIG_WRITE_FAILED"
							proto_block_restart "$config"
							return 1
						fi
						n=$((n + 1))
					else
						capped=1
					fi
				fi
			fi
		done
		set +f
		slot_count=$((n - 1))
		active_limit="$slot_count"
		if [ "$capped" = 1 ]; then
			logger -t hysteria -p daemon.notice \
				"$config: capped bundle at $link_limit links (max_links=${max_links:-auto})"
		fi
		if [ "$slot_count" -lt 1 ]; then
			proto_notify_error "$config" "MISSING_SERVER"
			proto_block_restart "$config"
			return 1
		fi
		case "$multilink" in
		0 | no | off | false) ;;
		1 | yes | on | true) ;;
		*)
			if [ "$slot_count" -le 1 ]; then
				use_mp=0
			elif [ "$use_mp" != 1 ]; then
				use_mp=1
				if ! hysteria_have_multilink; then
					proto_notify_error "$config" "MLPPP_UNSUPPORTED"
					proto_block_restart "$config"
					return 1
				fi
				if [ -n "$data_streams" ] && [ "$data_streams" -gt 0 ] 2>/dev/null; then
					proto_notify_error "$config" "MLPPP_DATASTREAMS_CONFLICT"
					proto_block_restart "$config"
					return 1
				fi
			fi
			;;
		esac
		cfgfile=$(hysteria_slot_yaml "$config" 1)
	fi

	local link_mru bundle_mtu=""
	hysteria_mtu_sweep "$config" "$mtu" "$slot_count" "$config_file"
	hysteria_learned_mru "$config" "$mtu" "$slot_count" "$config_file"
	link_mru="$HYSTERIA_LEARNED_MRU"
	[ -n "$link_mru" ] || link_mru="$mtu"
	if [ "$link_mru" != "$mtu" ]; then
		logger -t hysteria -p daemon.notice \
			"$config: starting pppd at the stored link MRU $link_mru of slot $HYSTERIA_LEARNED_SLOT, not the configured $mtu"
	fi
	[ "$use_mp" = 1 ] && bundle_mtu=$((link_mru - HYSTERIA_MP_OVERHEAD))
	hysteria_ipv6_apply "$config" "$link_mru" "$use_mp" "$HYSTERIA_LEARNED_SLOT"
	[ -n "$config_file" ] || hysteria_lastlinks_save "$config" "$slot_count"
	[ -n "$config_file" ] || hysteria_connectivity_targets_sync "$config" "$slot_count"

	# ppp.sh names the device "${proto}-${config}" unless the config carries a
	# pppname, which would make this one "hysteria-wan". Default it to the shorter
	# form the LuCI page expects, and leave an operator's own choice alone.
	#
	# It goes into the config object rather than a shell variable because
	# ppp_generic_setup re-reads pppname from there before applying its own
	# default, and would overwrite anything set here.
	#
	# Truncated to what a network device name can hold. Linux allows 15
	# characters, and the kernel silently shortens anything longer -- which would
	# be survivable on its own, except that LuCI computes the same name
	# independently and would compute the untruncated one, stop recognising the
	# device as this interface's, and show a working link as down.
	#
	# The supervisors are told this name too: it is half of the gate they wait on,
	# so it has to be the name that actually reaches the kernel. That is why the
	# default is computed into a shell variable first and pushed into the config
	# object second, rather than only into the object.
	local pppname
	json_get_var pppname pppname
	[ -n "$pppname" ] || pppname="hy-$(echo "$config" | cut -c1-12)"
	json_add_string pppname "$pppname"

	# Hold on to the delegated IPv6 prefix across a reconnect. ppp.sh makes this
	# opt-in, so without it every redial releases the prefix and the LAN is
	# renumbered for a link that was only down for a moment. LuCI's PPPoE page
	# defaults it on for the same reason.
	local norelease
	json_get_var norelease norelease
	[ -n "$norelease" ] || json_add_string norelease 1

	# Adaptive LCP echo, off for a bundle.
	#
	# ppp.sh turns it on unless told otherwise (keepalive_adaptive defaults to 1)
	# and that is the right default for an ordinary link: it skips an echo
	# whenever the interface counters moved since the last one, keeping a busy
	# link quiet. The skip test reads those counters by the global ifname, and on
	# a multilink holder that name is still the empty string when LCP comes up --
	# set_ifunit() does not run until mp_join_bundle(), a moment later. So the
	# first echo asks the kernel for the statistics of an interface called "",
	# which fails four ways at once:
	#
	#   get_ppp_stats_rtnetlink: Invalid argument (line 1804)
	#   /sys/class/net//statistics/rx_bytes: No such file or directory
	#   statistics falling back to ioctl which only supports 32-bit counters
	#   Couldn't get PPP statistics: No such device
	#
	# Three errors and a warning in syslog on every successful connect, and a
	# demotion to 32-bit byte counters that outlasts the call that caused it. The
	# member links already leave adaptive out for the same reason -- see the note
	# beside lcp-echo-failure in hysteria2-ppp-link -- and this is the holder's
	# half of it. Failure detection is untouched: lcp-echo-interval and
	# lcp-echo-failure still come from keepalive, and they are what notices a link
	# going quiet.
	if [ "$use_mp" = 1 ]; then
		json_add_string keepalive_adaptive 0
	fi

	# Extra pppd options are accumulated in the positional parameters rather than
	# in a string. They are operator-supplied, and a bundle name with a space in
	# it would otherwise word-split into two more pppd options.
	#
	# $1 was captured into $config at the top, so clearing them costs nothing.
	set --

	if [ "$use_mp" = 1 ]; then
		[ -n "$endpoint" ] || endpoint=$(hysteria_epdisc "$config" "$username")

		# pppd keys a bundle on what the *peer* presented -- the name it
		# authenticated as, and the discriminator it sent. An LNS does neither: it
		# authenticates us rather than the other way round, and it need not send a
		# discriminator at all. The key can therefore collapse to something every
		# MP bundle on this router shares, and two unrelated hysteria interfaces
		# would silently merge into one.
		#
		# "bundle" is the part of that key we control. It never goes on the wire;
		# it exists to keep this interface's links to themselves.
		[ -n "$bundle" ] || bundle="hysteria-$config"

		# ppp_generic_setup appends "$@" after everything it generates, and the
		# "file" below is expanded where it sits, so everything here is parsed
		# after ppp.sh's own options. For most options that is all it takes:
		# pppd keeps the last setting, and ours is last.
		#
		# The exception is options carrying OPT_PRIO, where a value's source
		# outranks its position -- OPRIO_CMDLINE beats OPRIO_CFGFILE, so a
		# command-line setting cannot be overridden from a file at all, silently.
		# Of what we set here only "mru" is both OPT_PRIO and something ppp.sh
		# passes, and ppp.sh derives it from the same uci mtu we read below, so
		# the value it wins with is the value we wanted. The line stays because
		# ppp.sh omits mtu/mru entirely when uci does not set one, and then ours
		# is the only setting there is. multilink, mrru, bundle and endpoint are
		# also OPT_PRIO but ppp.sh never sets them, so they beat the default.
		# mtu and the four script hooks are not OPT_PRIO, so position decides and
		# ours wins.
		#
		# mtu is the bundle: six octets below what one link carries, because a
		# packet sent as a single fragment -- which is what happens whenever the
		# bundle is down to one live link -- still has to fit the transport. mru
		# and mrru stay at the link ceiling: what one link can receive is not
		# reduced by the multilink header, and lowering mru would drag the
		# advertised MRRU down with it.
		# Written to a file and passed as one "file <path>" pair, rather than as
		# thirty argv words.
		#
		# netifd hands the whole invocation to pppd through a single
		# "ubus call network.interface notify_proto" command line, and that has a
		# length ceiling. The options below had grown to sit right on it: adding
		# eight characters via pppd_options truncated the ubus argument, ubus
		# printed its usage instead of running, proto_run_command failed, and
		# netifd tore the interface down and retried -- several times a second,
		# indefinitely. A config option should never be able to do that.
		#
		# One indirection removes the ceiling entirely, and matches how member
		# links have always been configured.
		local holderopts
		holderopts="/var/run/hysteria-$config.pppd"
		if ! hysteria_private_file "$holderopts"; then
			proto_notify_error "$config" "CONFIG_WRITE_FAILED"
			proto_block_restart "$config"
			return 1
		fi
		{
			echo "multilink"
			echo "bundle $(hysteria_ppp_quote "$bundle")"
			echo "endpoint $(hysteria_ppp_quote "$endpoint")"
			echo "mtu $bundle_mtu"
			echo "mrru $link_mru"
			echo "set HYSTERIA_IFACE=$config"
			echo "set HYSTERIA_GATE=$(hysteria_gate_file "$config")"
			echo "set HYSTERIA_FLOOR=$(hysteria_floor_file "$config")"
			echo "set HYSTERIA_ROTOR=$(hysteria_rotor_file "$config")"
			echo "set HYSTERIA_TUNDNS=$(hysteria_tunnel_dns_file "$config")"
			echo "set HYSTERIA_BUNDLE_MTU=$bundle_mtu"
			echo "ip-up-script /lib/netifd/hysteria-ppp-up"
			echo "ip-down-script /lib/netifd/hysteria-ppp-down"
			echo "ipv6-up-script /lib/netifd/hysteria-ppp-up"
			echo "ipv6-down-script /lib/netifd/hysteria-ppp-down"
		} >> "$holderopts"

		# mru goes on the command line and not in the file above, and it is the
		# one option here that has to. It carries OPT_PRIO, and process_option
		# refuses a value whose priority is below the stored one -- a file is
		# OPRIO_CFGFILE (1) against ppp.sh's own "mru $mtu" at OPRIO_CMDLINE (2),
		# so a file can never override it and does not say why. Position is what
		# decides between two values of equal priority, and ppp_generic_setup
		# appends "$@" after everything it generates, so this one is later and
		# wins.
		#
		# Left in the file it silently kept the configured ceiling: the bundle
		# MTU dropped to the measured figure while the MRU advertised to the LNS
		# stayed where it was, so the far end went on sending frames this side had
		# just measured the path as unable to carry. That is the exact failure the
		# measurement exists to prevent, in the one direction nothing here would
		# have noticed.
		#
		# mtu and mrru stay in the file. mtu is not OPT_PRIO, so its position
		# there -- after ppp.sh's -- is enough, and ppp.sh never sets mrru at all.
		set -- mru "$link_mru" file "$holderopts"
	else
		# The same figure, reaching pppd the same way, for an interface with one
		# server. This is where the measurement used to stop: link_mru was
		# computed and logged for every interface but only ever applied inside the
		# branch above, so a single-server link went on being started at the
		# configured ceiling while the log said otherwise. Nothing else passes
		# mtu or mru here, so ppp.sh's -- built from the configured value -- was
		# the only setting there was.
		#
		# No MLPPPOverhead: without multilink there is no bundle sitting below the
		# link, and no fragment header to leave room for. What the link carries is
		# what the interface gets.
		set -- mtu "$link_mru" mru "$link_mru"
	fi
	if [ "$HYSTERIA_IPV6_STATE" = too_small ]; then
		set -- "$@" noipv6
	fi

	local nohostroute route_pin=1
	nohostroute=$( { config_load network && config_get "$config" nohostroute; } 2>/dev/null )
	case "$nohostroute" in
	1 | yes | on | true) route_pin=0 ;;
	esac

	# What a status reader needs to describe this interface, and nothing else.
	#
	# Everything here is already in the .link env file, which is mode 600 because
	# the PPP password is in it too. A reader answering an unprivileged query
	# should not have to open that file at all -- not "should open it carefully",
	# should not have to. This one is mode 644 and holds no secret, so the
	# question of what it might leak does not arise.
	#
	# Written for single-server interfaces as well. "Which server is connected"
	# has one answer there rather than none, and an interface that vanishes from
	# the status page as soon as multilink is turned off is a worse answer than
	# a short list.
	local metafile
	metafile=$(hysteria_meta_file "$config")
	rm -f "$metafile"
	if touch "$metafile" 2>/dev/null && chmod 644 "$metafile" 2>/dev/null; then
		{
			echo "ifname=$pppname"
			echo "multilink=$use_mp"
			echo "slots=$slot_count"
			[ "$active_limit" -lt "$slot_count" ] && echo "max_links=$active_limit"
			# link_mru rather than the configured mtu: this file answers "what is
			# this interface", and after a session has measured the path those are
			# different numbers. Reporting the ceiling here showed an MTU no packet
			# on the interface was ever built to, which is worse than showing
			# nothing -- it is the figure an operator would check against when the
			# link is dropping large packets, and it would agree with them.
			hysteria_meta_mtu "$link_mru" "$mtu" "$config_file"
			hysteria_meta_route_pin "$route_pin"
			[ "$use_mp" = 1 ] || echo "servers_ignored=$hysteria_extra_count"
			[ "$use_mp" = 1 ] && echo "bundle_mtu=$bundle_mtu"
			[ -n "$bundle" ] && echo "bundle=$bundle"
			[ -n "$endpoint" ] && echo "endpoint=$endpoint"
		} >> "$metafile"
	else
		# Not fatal, and deliberately so. This file exists to be read by a status
		# page; an interface must never fail to come up because one could not be
		# written.
		echo "hysteria: cannot write $metafile, link status will be unavailable" >&2
	fi

	# pppd runs the pty argument with execl("/bin/sh", "sh", "-c", ...), so the
	# string is word-split and glob-expanded a second time by that shell. The
	# paths are quoted for that second pass; the status file variable is what the
	# client records a terminal failure in, and teardown reads it back.
	#
	# The redirect is fd 2 and nothing else -- stdin and stdout are the pty and
	# carry PPP frames. Without it a single-link interface has the same blind spot
	# a bundle used to: pppd reports "LCP: timeout sending Config-Requests" and the
	# client's own account of why it could not reach the server goes nowhere.
	# Truncated here rather than by the client so that each attempt starts clean
	# and teardown replays only the run that just failed.
	# Conditional, because the redirect lives inside the string pppd hands to
	# "sh -c": a path that cannot be opened does not degrade to an uncaptured
	# stderr, it fails that shell and pppd gets no transport at all. A diagnostic
	# must never be able to take the link down.
	local holder_err pty_err=""
	holder_err=$(hysteria_holder_err "$config")
	rm -f "$holder_err"
	if touch "$holder_err" 2>/dev/null && chmod 600 "$holder_err" 2>/dev/null; then
		pty_err=" 2>>'$holder_err'"
	fi

	local pty_pin=""
	[ "$route_pin" = 1 ] &&
		pty_pin="HYSTERIA_PPP_ROUTE='$(hysteria_slot_pins "$config" 1)' "

	local HY_FLOOR_SLOT="" HY_FLOOR_SERVER="" HY_FLOOR_REASON="" HY_FLOOR_DETAIL=""
	local pty_admission="" dial_floor="" floor_msg=""
	if hysteria_floor_pick "$config" "$slot_count" "$config_file"; then
		pty_admission="HYSTERIA_PPP_ADMISSION='off' "
		dial_floor="HY_FLOOR_SLOT='$HY_FLOOR_SLOT' "
		floor_msg="$HY_FLOOR_REASON"
		[ -n "$HY_FLOOR_DETAIL" ] && floor_msg="$floor_msg ($HY_FLOOR_DETAIL)"
		logger -t hysteria -p daemon.warn \
			"$config: every candidate failed admission in this cycle; bringing up least-bad slot $HY_FLOOR_SLOT ($HY_FLOOR_SERVER) fail-open: $floor_msg"
		hysteria_lasterr_write "$config" "$HY_FLOOR_SLOT" "$HY_FLOOR_REASON" \
			"fail-open holder after all candidates refused${HY_FLOOR_DETAIL:+: $HY_FLOOR_DETAIL}"
		( proto_notify_error "$config" "$HY_FLOOR_REASON" )
	fi

	local interval lcp_failure
	[ -n "$keepalive" ] || keepalive="5 1"
	interval="${keepalive##*[, ]}"
	[ "$interval" = "$keepalive" ] && interval=5
	lcp_failure="${keepalive%%[, ]*}"

	local use_mgr=0
	if hysteria_mgr_running && hysteria_mgr_register; then
		use_mgr=1
		if [ "$use_mp" != 1 ]; then
			set -- "$@" set "HYSTERIA_IFACE=$config" \
				ip-up-script /lib/netifd/hysteria-ppp-up \
				ip-down-script /lib/netifd/hysteria-ppp-down \
				ipv6-up-script /lib/netifd/hysteria-ppp-up \
				ipv6-down-script /lib/netifd/hysteria-ppp-down
		fi
	fi

	# HYSTERIA_PPP_STATE is set here as well as on the bundle path, because a
	# single-server interface has the same question asked of it -- "is the server
	# connected" -- and the same answer available only from the client. Slot 1 is
	# the only slot there is when this line is the one that runs.
	local pty_mtu
	pty_mtu=$(hysteria_pty_mtu_env "$(hysteria_slot_mtu "$config" 1)" "$cfgfile")
	local pty_cmd="GOGC='$HYSTERIA_CLIENT_GOGC' GOMEMLIMIT='$HYSTERIA_CLIENT_GOMEMLIMIT' HYSTERIA_PPP_STATUS='$statusfile' HYSTERIA_PPP_STATE='$(hysteria_slot_client "$config" 1)' ${pty_mtu}HYSTERIA_PPP_BYTES='$(hysteria_slot_bytes "$config" 1)' ${pty_admission}$pty_pin/usr/bin/hysteria2-ppp client -c '$cfgfile'$pty_err"

	if [ "$use_mp" = 1 ] || [ "$slot_count" -gt 1 ] || [ "$use_mgr" = 1 ]; then
		# Under MP (or a single-link rotation pool with multiple discovered LACs,
		# or when hysteria-mgr coordinates the interface), this pppd does not dial
		# a fixed server directly: it claims the next slot via hysteria2-ppp-dial.
		#
		# Deliberately no "kill -TERM $PPID" here. Signalling pppd when the
		# transport dies is what turns one server's loss into a full rebuild, and
		# that is exactly the asymmetry this design removes.
		local dial_cap=""
		[ "$active_limit" -lt "$slot_count" ] && dial_cap=" '$active_limit'"
		pty_cmd="${dial_floor}HY_ROUTE_PIN='$route_pin' /usr/libexec/hysteria2-ppp-dial '$config' '$slot_count'${dial_cap}"
	fi

	if [ "$use_mgr" != 1 ] && [ "$use_mp" = 1 ]; then
		# The supervisors are handed a file rather than an argument list. The PPP
		# password is in here, and anything a member pppd is given on its command
		# line is readable from ps by every user on the router.
		local lenv
		lenv=$(hysteria_link_env "$config")
		if ! hysteria_private_file "$lenv"; then
			proto_notify_error "$config" "CONFIG_WRITE_FAILED"
			proto_block_restart "$config"
			return 1
		fi
		{
			hysteria_env_line HY_IFNAME "$pppname"
			hysteria_env_line HY_GATE "$(hysteria_gate_file "$config")"
			hysteria_env_line HY_BUNDLE "$bundle"
			hysteria_env_line HY_EPDISC "$endpoint"
			hysteria_env_line HY_LINK_MRU "$link_mru"
			hysteria_env_line HY_BUNDLE_MTU "$bundle_mtu"
			hysteria_env_line HY_USER "$username"
			hysteria_env_line HY_PASS "$password"
			hysteria_env_line HY_LCP_INTERVAL "$interval"
			hysteria_env_line HY_LCP_FAILURE "$lcp_failure"
			# ppp.sh applies pppd_options to the holder only, so a member link
			# inherited none of it -- and a member's LCP exchange is exactly what
			# distinguishes "did not join the bundle" from "was refused MRRU".
			# Forwarded whole rather than filtered to "debug", so that anything an
			# operator sets to diagnose the holder applies to every link.
			#
			# The supervisor emits these BEFORE its own options, so that the ones
			# a member cannot do without -- noip, noipv6, maxfail 1, the bundle
			# name -- still win. pppd takes the last occurrence of an option.
			hysteria_env_line HY_PPPD_OPTIONS "$pppd_options"
			hysteria_env_line HY_ROUTE_PIN "$route_pin"
		} >> "$lenv"

		# One supervisor per concurrent active link slot (active_limit, which
		# equals slot_count unless max_links caps concurrency over a larger DNS SD
		# LAC rotation pool). With the pool holding one slot for the holder pppd,
		# active_limit - 1 supervisors run member links and one stands by as spare
		# to pick up the next LAC in the rotation whenever a link drops.
		#
		# Detached on purpose. netifd signals the one process it started and never
		# walks the tree below it, so a supervisor that stayed this script's child
		# would simply be orphaned when the script exits; making that explicit, and
		# recording the pid, is what lets teardown reach it again.
		local sup=1
		while [ "$sup" -le "$active_limit" ]; do
			if [ "$active_limit" -lt "$slot_count" ]; then
				/usr/libexec/hysteria2-ppp-link "$config" "$sup" "$slot_count" "$active_limit" >/dev/null 2>&1 &
			else
				/usr/libexec/hysteria2-ppp-link "$config" "$sup" "$slot_count" >/dev/null 2>&1 &
			fi
			echo $! > "$(hysteria_sup_pid "$config" "$sup")"
			sup=$((sup + 1))
		done
	fi

	ppp_generic_setup "$config" "$@" pty "$pty_cmd"
}

# Each notification that this function sends runs in a subshell. A netifd
# function that sends one starts with json_init, which clears the configuration
# object of the shell that calls it, and ppp_generic_teardown reads the authfail
# option from that object after them.
#
# hysteria_pins_sweep runs a second time as the last command, because the pass
# inside hysteria_links_stop runs first and cannot see the pin of the holder.
# The last pass catches the ordinary failure: netifd runs teardown because pppd
# exited by itself, on a transport that died or an LCP timeout, so the client of
# the holder is gone, the owner of its pin is dead and the sweep removes the
# pin. Without that pass the link that carried the traffic leaves a host route
# behind at each such teardown.
#
# The last pass does not reliably catch an ifdown that the operator gives.
# ppp_generic_teardown ends in proto_kill_command, which is notify_proto action
# 2: netifd calls kill() and returns, and does not wait for pppd to stop. The
# sweep can then find the client of the holder alive and leave its ledger as it
# is; the sweep writes a ledger only when it removed a line from it, so nothing
# is put back over the line that the client removes a moment later. The client
# covers that case: pppd passes the signal to its pty child through kill_my_pg,
# and a client that gets SIGTERM removes its own pin as it exits. A client that
# is killed outright removes nothing, and the pass that hysteria_links_stop
# makes at the next setup removes its pin.
#
# The pass costs one failed glob when there is nothing to do, because the
# ledger files are gone on every path where the clients exited cleanly.
proto_hysteria_teardown() {
	local config="$1"
	local statusfile="/var/run/hysteria-$config.status"
	local reason="" detail=""
	local HY_HOLDER_REASON="" HY_HOLDER_DETAIL="" HY_USER_STOP=0
	local holdererr errlines line

	# Harvest the holder's failure record into the fail-open floor before
	# hysteria_links_stop sweeps the per-slot files. Pass netifd's $ERROR so
	# pppd-first timeouts (where the client was signalled mid-connect and left
	# no .client file) still advance the cycle, while a user ifdown does not.
	hysteria_floor_harvest "$config" "${ERROR:-}"
	detail="$HY_HOLDER_DETAIL"

	# Read terminal status file before notifying hysteria-mgr so permanent
	# errors (AUTH_FAILED, NO_ROUTE) reach the manager even if the client
	# event datagram was raced by teardown.
	[ -f "$statusfile" ] && read -r reason < "$statusfile"
	[ -n "$reason" ] || reason="$HY_HOLDER_REASON"

	if hysteria_mgr_running; then
		hysteria_mgr_holder_down
	fi

	# Supervisors first. They are gated on the bundle device, so they would stop
	# on their own once it goes -- but only after a poll interval, and an ifdown
	# that returns while a pppd it did not account for is still dialling is the
	# kind of thing that turns into "the interface came back up by itself".
	hysteria_links_stop "$config"

	rm -f "$statusfile" "$(hysteria_gate_file "$config")"

	# Say it in syslog as well as on netifd's error channel. proto_notify_error
	# writes a ubus interface error record, which ifstatus shows live and which
	# logread never sees at all -- so the reason the holder's link died was
	# readable only for as long as it stayed dead, and an outage that had already
	# recovered could not be explained from the log afterwards. Members have said
	# this for themselves all along ("link ended" in hysteria2-ppp-link); this is
	# the holder's half, and the holder is the link whose failure takes the
	# interface down.
	if [ -n "$reason" ]; then
		hysteria_iferr_write "$config" "$reason" "$detail"
		if [ -n "$detail" ]; then
			logger -t hysteria -p daemon.warn "$config: link ended: $reason ($detail)"
		else
			logger -t hysteria -p daemon.warn "$config: link ended: $reason"
		fi
	fi

	# And whatever the holder's client wrote on the way out. This is the only
	# place it can be replayed: the client is pppd's pty child and dies with it,
	# so unlike a member -- whose supervisor outlives its pppd and does this for
	# it -- nothing else is left running to read the file back.
	#
	# Capped for the same reason the supervisor's replay is: a transport that
	# fails immediately makes netifd rebuild the interface every 36 seconds, and
	# an uncapped replay at each rebuild would fill the log ring with the same
	# lines and evict the "dialling" lines that name the server which failed.
	holdererr=$(hysteria_holder_err "$config")
	if [ -s "$holdererr" ]; then
		errlines=0
		while read -r line; do
			[ -n "$line" ] || continue
			errlines=$((errlines + 1))
			[ "$errlines" -le 10 ] &&
				logger -t hysteria -p daemon.warn "$config: $line"
		done < "$holdererr"
		[ "$errlines" -gt 10 ] &&
			logger -t hysteria -p daemon.warn \
				"$config: $((errlines - 10)) further stderr lines suppressed"
	fi
	rm -f "$holdererr"

	case "$reason" in
	AUTH_FAILED | NO_ROUTE)
		# The two reasons that are facts about configuration rather than about the
		# network: a Hysteria2 credential the server refused, and an identity it
		# has no LNS group for. Neither is fixed by trying again, so stop netifd
		# redialling rather than let it loop until somebody notices.
		#
		# These strings are a contract with ReasonCode.String() in the Go client
		# and with the codes luci-proto-hysteria registers for display.
		( proto_notify_error "$config" "$reason" )
		( proto_block_restart "$config" )
		;;
	"") ;;
	*)
		( proto_notify_error "$config" "$reason" )
		hysteria_connectivity_signal link_down "$reason"
		;;
	esac

	hysteria_connectivity_targets_clear "$config"

	ppp_generic_teardown "$@"

	hysteria_pins_sweep "$config"
}

[ -z "$NOT_INCLUDED" ] || add_protocol hysteria
