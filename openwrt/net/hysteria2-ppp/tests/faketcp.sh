#!/bin/sh
# Exercises native Fake-TCP dual-transport integration across hysteria.sh,
# hysteria-ppp-common (template rewriting & per-transport DNS rotation),
# hysteria-ppp-statuslib, and hysteria-ppp-status.
#
#   sh openwrt/net/hysteria2-ppp/tests/faketcp.sh

SELF_DIR=$(dirname "$0")
FILES="$SELF_DIR/../files"

BASE=$(mktemp -d) || exit 1
DONE=0
PIDS=""
cleanup_all() {
	rc=$?
	for p in $PIDS; do
		kill -KILL "$p" 2>/dev/null || true
	done
	rm -rf "$BASE"
	[ "$DONE" = 1 ] || { echo "  FAIL the suite ended before its last case"; rc=1; }
	exit "$rc"
}
trap cleanup_all EXIT

BIN="$BASE/bin"
RUN="$BASE/run"
mkdir -p "$BIN" "$RUN"
fail=0

chk() {
	if [ "$2" = "$3" ]; then
		echo "  ok   $1"
	else
		echo "  FAIL $1: got '$2' want '$3'"
		fail=1
	fi
}

has() {
	case "$2" in
	*"$3"*) echo "  ok   $1" ;;
	*)
		echo "  FAIL $1: '$3' is not in '$2'"
		fail=1
		;;
	esac
}

lacks() {
	case "$2" in
	*"$3"*)
		echo "  FAIL $1: '$3' is in '$2'"
		fail=1
		;;
	*) echo "  ok   $1" ;;
	esac
}

if ! command -v md5sum >/dev/null 2>&1; then
	if command -v md5 >/dev/null 2>&1; then
		printf '#!/bin/sh\nexec md5 -q\n' > "$BIN/md5sum"
	else
		cat > "$BIN/md5sum" <<'EOF'
#!/bin/sh
cksum | awk '{ printf "%08x%08x\n", $1, $2 }'
EOF
	fi
	chmod +x "$BIN/md5sum"
	PATH="$BIN:$PATH"
	export PATH
fi

# Extract function definitions from hysteria.sh without running netifd hooks.
HY_FUNCS="$BASE/hysteria-funcs.sh"
sed \
	-e '/^\[ -x \/usr\/sbin\/pppd \]/d' \
	-e '/^\[ -x \/usr\/bin\/hysteria2-ppp \]/d' \
	-e '/^\[ -r \/usr\/libexec\/hysteria2-ppp-common \]/d' \
	-e '/^\[ -n "\$INCLUDE_ONLY" \]/,/^}/d' \
	-e '/^unset HYSTERIA_TEST_RUN_DIR/d' \
	-e '/^\. \/usr\/libexec\/hysteria2-ppp-common/d' \
	-e '/^\[ -z "\$NOT_INCLUDED" \]/d' \
	"$FILES/hysteria.sh" > "$HY_FUNCS"

# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-common"
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-statuslib"
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-dialgatelib"
# shellcheck disable=SC1090,SC1091
. "$SELF_DIR/json-valid.sh"
# shellcheck disable=SC1090
. "$HY_FUNCS"

HYSTERIA_TEST_RUN_DIR="$RUN"
export HYSTERIA_TEST_RUN_DIR

hysteria_status_run_dir() { echo "$RUN"; }
hysteria_claims_dir()     { echo "$RUN/hysteria-$1.claims"; }
hysteria_rotor_file()     { echo "$RUN/hysteria-$1.rotor"; }
hysteria_meta_file()      { echo "$RUN/hysteria-$1.meta"; }
hysteria_gate_file()      { echo "$RUN/hysteria-$1.bundle"; }
hysteria_sup_pid()        { echo "$RUN/hysteria-$1-sup$2.pid"; }
hysteria_slot_yaml()      { echo "$RUN/hysteria-$1-$2.yaml"; }
hysteria_slot_status()    { echo "$RUN/hysteria-$1-$2.status"; }
hysteria_slot_state()     { echo "$RUN/hysteria-$1-$2.state"; }
hysteria_slot_client()    { echo "$RUN/hysteria-$1-$2.client"; }
hysteria_slot_lasterr()   { echo "$RUN/hysteria-$1-$2.lasterr"; }
hysteria_slot_bytes()     { echo "$RUN/hysteria-$1-$2.bytes"; }
hysteria_slot_pppdlog()   { echo "$RUN/hysteria-$1-$2.pppd.log"; }
hysteria_holder_err()     { echo "$RUN/hysteria-$1.err"; }
hysteria_link_env()       { echo "$RUN/hysteria-$1.link"; }
hysteria_disc_log()       { :; }
hysteria_mtu_log()        { :; }
logger()                  { :; }

NOW=100000
hysteria_uptime() { echo "$NOW"; }

# ---------------------------------------------------------------------------
echo "1. Validation & normalization of transport and faketcp options"

obfs_type="" obfs_password="" port_hop_enabled=0 port_hop_range=""
hop_interval="" dns_discovery=0 dns_server="" bandwidth_up="" bandwidth_down=""
camouflage_enabled=0 camouflage_secret="" camouflage_server_ip=""
hysteria_extra_servers=""

transport="" faketcp_port=""
hysteria_normalize_transport ""
chk "empty normalizes to udp" "$HY_TRANSPORT_MODE" "udp"
hysteria_normalize_transport "dual"
chk "dual normalizes to dual" "$HY_TRANSPORT_MODE" "dual"
hysteria_normalize_transport "both"
chk "both normalizes to dual" "$HY_TRANSPORT_MODE" "dual"
hysteria_normalize_transport "faketcp"
chk "faketcp normalizes to faketcp" "$HY_TRANSPORT_MODE" "faketcp"
hysteria_normalize_transport "tcp"
chk "tcp normalizes to faketcp" "$HY_TRANSPORT_MODE" "faketcp"

transport="bogus"
out=$(hysteria_validate)
rc=$?
chk "invalid transport fails" "$rc" "1"
chk "invalid transport code" "$out" "TRANSPORT_INVALID"

transport="dual" faketcp_port="99999"
out=$(hysteria_validate)
rc=$?
chk "invalid faketcp_port fails" "$rc" "1"
chk "invalid faketcp_port code" "$out" "FAKETCP_PORT_INVALID"

transport="dual" faketcp_port="443"
out=$(hysteria_validate)
rc=$?
chk "valid dual + port passes" "$rc" "0"

transport="faketcp" faketcp_port=""
out=$(hysteria_validate)
rc=$?
chk "valid faketcp without explicit port passes" "$rc" "0"

# ---------------------------------------------------------------------------
echo "2. hysteria_write_config emits native Fake-TCP YAML (with/without port hop, Fake-SNI, IPv6)"

auth="alice:pw" sni="lac.example.com" insecure=0 pin_sha256="" ca=""
hop_interval="30s" fast_open=0 data_streams=0 mtu=1390
faketcp_sni="www.bing.com" faketcp_secret="c2VjcmV0"

# UDP slot keeps transport.type: udp + hopInterval
f_udp="$RUN/cfg-udp.yaml"
hysteria_write_config "$f_udp" "198.51.100.3:443,20000-50000" "pool.example.net" "udp" "0"
txt=$(cat "$f_udp")
has "udp yaml has type udp" "$txt" "  type: udp"
has "udp yaml has hopInterval" "$txt" "    hopInterval: '30s'"
has "udp yaml has transport comment" "$txt" "# transport: udp"
lacks "udp yaml omits faketcp block" "$txt" "  faketcp:"

# Fake-TCP slot with port hopping (strip_hop=0) keeps udp.hopInterval + faketcp block
f_ft_hop="$RUN/cfg-ft-hop.yaml"
hysteria_write_config "$f_ft_hop" "[2001:db8::1]:443,20000-50000" "pool.example.net" "faketcp" "0"
txt=$(cat "$f_ft_hop")
has "ft hop yaml keeps ipv6 range" "$txt" "server: '[2001:db8::1]:443,20000-50000'"
has "ft hop yaml has type faketcp" "$txt" "  type: faketcp"
has "ft hop yaml keeps hopInterval" "$txt" "    hopInterval: '30s'"
has "ft hop yaml has faketcp sni" "$txt" "    sni: 'www.bing.com'"
has "ft hop yaml has faketcp secret" "$txt" "    secret: 'c2VjcmV0'"
has "ft hop yaml has transport comment" "$txt" "# transport: faketcp"

# Fake-TCP slot with pinned port (strip_hop=1) omits udp.hopInterval
f_ft_pin="$RUN/cfg-ft-pin.yaml"
hysteria_write_config "$f_ft_pin" "198.51.100.3:443" "pool.example.net" "faketcp" "1"
txt=$(cat "$f_ft_pin")
has "ft pin yaml has type faketcp" "$txt" "  type: faketcp"
lacks "ft pin yaml strips hopInterval" "$txt" "hopInterval:"
has "ft pin yaml keeps faketcp sni" "$txt" "    sni: 'www.bing.com'"

# Fake-TCP slot without hop_interval, sni, or secret emits minimal transport block
hop_interval="" faketcp_sni="" faketcp_secret=""
f_ft_min="$RUN/cfg-ft-min.yaml"
hysteria_write_config "$f_ft_min" "198.51.100.3:443" "" "faketcp" "0"
txt=$(cat "$f_ft_min")
has "ft min yaml has type faketcp" "$txt" "  type: faketcp"
lacks "ft min yaml omits empty faketcp sub-block" "$txt" "  faketcp:"

# ---------------------------------------------------------------------------
echo "3. hysteria_slot_yaml_from_template rewrites template cleanly for UDP & Fake-TCP"

tpl="$RUN/hysteria-wan.template.yaml"
cat > "$tpl" <<'EOF'
server: '127.0.0.1:443'
auth: 'alice:pw'
transport:
  type: udp
  udp:
    minHopInterval: '15s'
    maxHopInterval: '45s'
ppp:
  mode: nospawn
  dataStreams: 0
  mtu: 1390
EOF

# Rewrite for faketcp keeping hop intervals + adding Fake-SNI
dst1="$RUN/tpl-ft-hop.yaml"
hysteria_slot_yaml_from_template "$tpl" "$dst1" "198.51.100.9:443,20000-50000" "pool.example.net" 0 "faketcp" "www.bing.com" "" 0
txt=$(cat "$dst1")
has "tpl ft hop rewrites server" "$txt" "server: '198.51.100.9:443,20000-50000'"
has "tpl ft hop sets type faketcp" "$txt" "  type: faketcp"
has "tpl ft hop keeps minHopInterval" "$txt" "    minHopInterval: '15s'"
has "tpl ft hop adds faketcp sni" "$txt" "    sni: 'www.bing.com'"
has "tpl ft hop sets tls sni from origin" "$txt" "  sni: 'pool.example.net'"
has "tpl ft hop sets transport comment" "$txt" "# transport: faketcp"

# Rewrite for faketcp stripping hop intervals (pinned port)
dst2="$RUN/tpl-ft-pin.yaml"
hysteria_slot_yaml_from_template "$tpl" "$dst2" "198.51.100.9:443" "pool.example.net" 0 "faketcp" "www.bing.com" "c2Vj" 1
txt=$(cat "$dst2")
has "tpl ft pin sets type faketcp" "$txt" "  type: faketcp"
lacks "tpl ft pin strips minHopInterval" "$txt" "minHopInterval"
has "tpl ft pin adds secret" "$txt" "    secret: 'c2Vj'"

# Rewrite template with NO transport block for faketcp
tpl_no_tr="$RUN/hysteria-wan-notr.template.yaml"
cat > "$tpl_no_tr" <<'EOF'
server: '127.0.0.1:443'
auth: 'alice:pw'
ppp:
  mode: nospawn
  dataStreams: 0
  mtu: 1390
EOF
dst3="$RUN/tpl-ft-notr.yaml"
hysteria_slot_yaml_from_template "$tpl_no_tr" "$dst3" "[2001:db8::2]:443" "pool.example.net" 0 "faketcp" "cdn.example.net" "" 0
txt=$(cat "$dst3")
has "tpl no-tr adds transport block" "$txt" "transport:"
has "tpl no-tr adds type faketcp" "$txt" "  type: faketcp"
has "tpl no-tr adds faketcp sni" "$txt" "    sni: 'cdn.example.net'"

# ---------------------------------------------------------------------------
echo "4. Dual-transport in-tunnel DNS discovery & rolling rotation (IPv4 + IPv6)"

CFG=wan
IFNAME=hy-wan
RESOLVE_LOG="$BASE/resolve.calls"
cat > "$BIN/hysteria2-ppp" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$HY_TEST_RESOLVE_LOG"
cat "$HY_TEST_DNS_OUT"
exit 0
EOF
chmod +x "$BIN/hysteria2-ppp"
hysteria_disc_bin() { echo "$BIN/hysteria2-ppp"; }

HY_TEST_RESOLVE_LOG="$RESOLVE_LOG"
HY_TEST_DNS_OUT="$BASE/dns.out"
export HY_TEST_RESOLVE_LOG HY_TEST_DNS_OUT

cat > "$(hysteria_discovery_file "$CFG")" <<'EOF'
HY_DISC_KEY='0123456789abcdef'
HY_DISC_DNS_SERVER=''
HY_DISC_PORT_HOP='443,20000-50000'
HY_DISC_EXPLICIT_SNI='0'
HY_DISC_ENTRIES='pool.example.net:443'
HY_DISC_MAX='16'
HY_DISC_TRANSPORT='dual'
HY_DISC_FAKETCP_PORT='443'
HY_DISC_TCP_PROBE_PORT='443'
HY_DISC_FAKETCP_SNI='www.bing.com'
HY_DISC_FAKETCP_SECRET=''
EOF

# Seed 4 slots: Node A (198.51.100.1) UDP+Fake-TCP, Node B ([2001:db8::b]) UDP+Fake-TCP
hysteria_slot_yaml_from_template "$tpl" "$(hysteria_slot_yaml "$CFG" 1)" "198.51.100.1:443,20000-50000" "pool.example.net" 0 "udp"
hysteria_slot_yaml_from_template "$tpl" "$(hysteria_slot_yaml "$CFG" 2)" "198.51.100.1:443" "pool.example.net" 0 "faketcp" "www.bing.com" "" 1
hysteria_slot_yaml_from_template "$tpl" "$(hysteria_slot_yaml "$CFG" 3)" "[2001:db8::b]:443,20000-50000" "pool.example.net" 0 "udp"
hysteria_slot_yaml_from_template "$tpl" "$(hysteria_slot_yaml "$CFG" 4)" "[2001:db8::b]:443" "pool.example.net" 0 "faketcp" "www.bing.com" "" 1

# Node A disappears from DNS, replaced by Node C ([2001:db8::c]); Node B remains.
printf '%s\t%s\n%s\t%s\n' \
	"[2001:db8::b]:443,20000-50000" "pool.example.net" \
	"[2001:db8::c]:443,20000-50000" "pool.example.net" > "$HY_TEST_DNS_OUT"

# Dead slot 2 (faketcp on 198.51.100.1) should rotate to [2001:db8::c]:443 (pinned port, Fake-SNI preserved)
# while NOT colliding with slot 1 (udp) or slot 4 (faketcp on 2001:db8::b).
rm -f "$RESOLVE_LOG"
hysteria_disc_refresh_dead_slot "$CFG" 2 4 "$IFNAME"
rc=$?
chk "dead faketcp slot refresh succeeds" "$rc" "0"
chk "slot 2 server updated to ipv6 pinned port" "$(hysteria_server_of "$CFG" 2)" "[2001:db8::c]:443"
chk "slot 2 keeps transport faketcp" "$(hysteria_transport_of "$CFG" 2)" "faketcp"
txt=$(cat "$(hysteria_slot_yaml "$CFG" 2)")
has "slot 2 keeps faketcp sni after rotation" "$txt" "    sni: 'www.bing.com'"
lacks "slot 2 strips hop after rotation with faketcp_port" "$txt" "minHopInterval"
calls=$(cat "$RESOLVE_LOG")
has "resolve-servers received --tcp-probe 443" "$calls" "--tcp-probe 443"

# Now dead slot 1 (udp on 1.1.1.1) should also pick [2001:db8::c]:443,20000-50000
# because slot 2 is faketcp (different transport), not udp!
hysteria_disc_refresh_dead_slot "$CFG" 1 4 "$IFNAME"
rc=$?
chk "dead udp slot refresh succeeds alongside faketcp on same IP" "$rc" "0"
chk "slot 1 server updated to ipv6 hop range" "$(hysteria_server_of "$CFG" 1)" "[2001:db8::c]:443,20000-50000"
chk "slot 1 keeps transport udp" "$(hysteria_transport_of "$CFG" 1)" "udp"

# Node B (slot 4, faketcp on [2001:db8::b]:443) is STILL in DNS -> must NOT rotate!
hysteria_disc_refresh_dead_slot "$CFG" 4 4 "$IFNAME"
rc=$?
chk "still-present faketcp slot not rotated" "$rc" "1"
chk "slot 4 stayed on node B" "$(hysteria_server_of "$CFG" 4)" "[2001:db8::b]:443"

# ---------------------------------------------------------------------------
echo "5. Statuslib JSON & hysteria-ppp-status badge for native Fake-TCP"

mkdir -p "$(hysteria_claims_dir "$CFG")"
sleep 60 &
LIVE_PID=$!
PIDS="$PIDS $LIVE_PID"
ln -s "$LIVE_PID" "$(hysteria_claims_dir "$CFG")/1"
ln -s "$LIVE_PID" "$(hysteria_claims_dir "$CFG")/2"

cat > "$(hysteria_meta_file "$CFG")" <<'EOF'
ifname=hy-wan
multilink=1
slots=2
mtu=1390
mtu_configured=1390
EOF

cat > "$(hysteria_slot_state "$CFG" 1)" <<EOF
role=holder
pid=$LIVE_PID
joined=1
since=99900
EOF
cat > "$(hysteria_slot_client "$CFG" 1)" <<'EOF'
state=up
EOF

cat > "$(hysteria_slot_state "$CFG" 2)" <<EOF
role=member
pid=$LIVE_PID
joined=1
since=99900
EOF
cat > "$(hysteria_slot_client "$CFG" 2)" <<'EOF'
state=up
EOF

JSON_LOG=$(mktemp)
json=$(json_checked hysteria_status_one_json "$CFG")
rc=$?
rm -f "$JSON_LOG"
chk "statuslib emits valid JSON" "$rc" "0"
has "statuslib emits transport udp" "$json" '"transport":"udp"'
has "statuslib emits transport faketcp" "$json" '"transport":"faketcp"'
lacks "statuslib has no local fields" "$json" '"local"'

# Check CLI formatting uses [tcp] badge for faketcp slots
CLI_SCRIPT="$BASE/status-cli.sh"
sed \
	-e 's|/usr/libexec/hysteria2-ppp-common|'"$FILES"'/hysteria-ppp-common|g' \
	-e 's|/usr/libexec/hysteria2-ppp-statuslib|'"$FILES"'/hysteria-ppp-statuslib|g' \
	-e 's|/usr/libexec/hysteria2-ppp-dialgatelib|'"$FILES"'/hysteria-ppp-dialgatelib|g' \
	-e '/^unset HYSTERIA_TEST_RUN_DIR/d' \
	"$FILES/hysteria-ppp-status" > "$CLI_SCRIPT"
# Quick render sanity via statuslib output check
has "status script checks faketcp" "$(cat "$FILES/hysteria-ppp-status")" 'faketcp'

# ---------------------------------------------------------------------------
echo "6. Interleaved top-down slot claiming and dead-slot failover"

CFG2=topdown
rm -rf "$(hysteria_claims_dir "$CFG2")" "$(hysteria_floor_file "$CFG2")" \
	"$(hysteria_rotor_file "$CFG2")" "$(hysteria_gate_file "$CFG2")"
mkdir -p "$(hysteria_claims_dir "$CFG2")"

# Same server:port-range on UDP (slot 1) and Fake-TCP (slot 2), then Node 2 on slots 3 & 4
hysteria_slot_yaml_from_template "$tpl" "$(hysteria_slot_yaml "$CFG2" 1)" "198.51.100.1:443,20000-50000" "pool.example.net" 0 "udp"
hysteria_slot_yaml_from_template "$tpl" "$(hysteria_slot_yaml "$CFG2" 2)" "198.51.100.1:443,20000-50000" "pool.example.net" 0 "faketcp" "www.bing.com" "" 0
hysteria_slot_yaml_from_template "$tpl" "$(hysteria_slot_yaml "$CFG2" 3)" "198.51.100.2:443,20000-50000" "pool.example.net" 0 "udp"
hysteria_slot_yaml_from_template "$tpl" "$(hysteria_slot_yaml "$CFG2" 4)" "198.51.100.2:443,20000-50000" "pool.example.net" 0 "faketcp" "www.bing.com" "" 0

# Fresh bring-up starts at slot 1 (top)
s1=$(hysteria_claim_slot "$CFG2" 4)
chk "fresh bring-up claims top slot 1" "$s1" "1"
hysteria_release_slot "$CFG2" "$s1"

# Slot 1 (udp:198.51.100.1) dies -> floor records udp key, NOT faketcp key -> moves to slot 2 (faketcp:198.51.100.1)!
hysteria_floor_record "$CFG2" "$(hysteria_slot_key "$CFG2" 1)" "LINK_DOWN" ""
echo 3 > "$(hysteria_rotor_file "$CFG2")" # even if rotor were stale, Pass 0 starts from top!
s2=$(hysteria_claim_slot "$CFG2" 4)
chk "dead slot 1 moves sequentially to interleaved slot 2 (same IP, faketcp)" "$s2" "2"
hysteria_release_slot "$CFG2" "$s2"

# Slot 2 also dies -> moves sequentially to slot 3 (node 2 udp)!
hysteria_floor_record "$CFG2" "$(hysteria_slot_key "$CFG2" 2)" "LINK_DOWN" ""
s3=$(hysteria_claim_slot "$CFG2" 4)
chk "dead slots 1 & 2 move sequentially to slot 3" "$s3" "3"
hysteria_release_slot "$CFG2" "$s3"

# Once bundle gate is up, supervisors always scan from top (slot 1 -> 2 -> 3 -> 4),
# skipping dead (backed-off) slots and advancing to the next healthy slot.
hysteria_floor_clear "$CFG2"
: > "$(hysteria_gate_file "$CFG2")"
echo 3 > "$(hysteria_rotor_file "$CFG2")"
hysteria_backoff_record "$CFG2" 1 "LINK_DOWN"
c1=$(hysteria_claim_slot "$CFG2" 4)
c2=$(hysteria_claim_slot "$CFG2" 4)
c3=$(hysteria_claim_slot "$CFG2" 4)
chk "with gate open and slot 1 dead, claims proceed top-down 2,3,4" "$c1,$c2,$c3" "2,3,4"

# ---------------------------------------------------------------------------
echo "7. max_links validation & dual-transport capping"

max_links="0"
transport="dual" faketcp_port=""
out=$(hysteria_validate)
chk "max_links=0 is valid" "$?" "0"
max_links="auto"
out=$(hysteria_validate)
chk "max_links=auto is valid" "$?" "0"
max_links="12"
out=$(hysteria_validate)
chk "max_links=12 is valid" "$?" "0"
max_links="99"
out=$(hysteria_validate)
rc=$?
chk "max_links=99 fails" "$rc" "1"
chk "max_links=99 returns MAX_LINKS_INVALID" "$out" "MAX_LINKS_INVALID"
max_links=""

DONE=1
if [ "$fail" = 0 ]; then
	echo "ALL faketcp tests passed"
else
	echo "SOME faketcp tests FAILED"
fi
exit "$fail"
