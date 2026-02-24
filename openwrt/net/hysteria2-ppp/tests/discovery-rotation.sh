#!/bin/sh
# Exercises in-tunnel DNS service discovery refresh, DNS-outage non-eviction,
# reactive dead-slot replacement, and proactive 1-by-1 rolling rotation in
# files/hysteria-ppp-common.
#
#   sh openwrt/net/hysteria2-ppp/tests/discovery-rotation.sh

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
CFG=wan
IFNAME="hy-wan"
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

# Stub hysteria2-ppp binary recording every resolve-servers invocation.
RESOLVE_LOG="$BASE/resolve.calls"
cat > "$BIN/hysteria2-ppp" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$HY_TEST_RESOLVE_LOG"
is_probe=0
is_strict=0
for arg in "$@"; do
	case "$arg" in
	--probe) is_probe=1 ;;
	--require-reachable) is_strict=1 ;;
	esac
done
if [ "$is_strict" = 1 ] && [ -f "$HY_TEST_STRICT_FAIL" ]; then
	exit 1
fi
if [ -f "$HY_TEST_DNS_FAIL" ]; then
	exit 1
fi
if [ "$is_probe" = 1 ] && [ -f "$HY_TEST_PROBE_OUT" ]; then
	cat "$HY_TEST_PROBE_OUT"
	exit 0
fi
[ -f "$HY_TEST_DNS_OUT" ] && cat "$HY_TEST_DNS_OUT"
exit 0
EOF
chmod +x "$BIN/hysteria2-ppp"

HY_TEST_RESOLVE_LOG="$RESOLVE_LOG"
HY_TEST_DNS_OUT="$BASE/dns.out"
HY_TEST_PROBE_OUT="$BASE/probe.out"
HY_TEST_DNS_FAIL="$BASE/dns.fail"
HY_TEST_STRICT_FAIL="$BASE/strict.fail"
export HY_TEST_RESOLVE_LOG HY_TEST_DNS_OUT HY_TEST_PROBE_OUT HY_TEST_DNS_FAIL HY_TEST_STRICT_FAIL

# Load hysteria-ppp-common with /var/run pointed at $RUN.
sed "s|/var/run|$RUN|g" "$FILES/hysteria-ppp-common" > "$BASE/common"
HYSTERIA_TEST_RUN_DIR="$RUN"
# shellcheck disable=SC1090
. "$BASE/common"

NOW=1000
hysteria_uptime() { echo "$NOW"; }
hysteria_disc_bin() { echo "$BIN/hysteria2-ppp"; }
LOGS="$BASE/logs"
hysteria_disc_log() { printf '%s: %s\n' "$1" "$2" >> "$LOGS"; }
hysteria_disc_pid_is_client() { kill -0 "$1" 2>/dev/null; }

spawn_sleeper() {
	sleep 60 >/dev/null 2>&1 </dev/null &
	SLEEPER_PID=$!
	PIDS="$PIDS $SLEEPER_PID"
}

seed_bundle() {
	rm -rf "$RUN" "$RESOLVE_LOG" "$LOGS" "$HY_TEST_DNS_FAIL" "$HY_TEST_STRICT_FAIL" "$HY_TEST_PROBE_OUT"
	mkdir -p "$RUN" "$(hysteria_claims_dir "$CFG")"
	NOW=1000

	cat > "$(hysteria_template_yaml "$CFG")" <<'EOF'
server: '127.0.0.1:443'
auth: 'secret-token'
tls:
  pinSHA256: 'deadbeef'
ppp:
  mode: nospawn
  dataStreams: 0
  mtu: 1390
EOF
	chmod 600 "$(hysteria_template_yaml "$CFG")"

	cat > "$(hysteria_discovery_file "$CFG")" <<'EOF'
HY_DISC_KEY='0123456789abcdef'
HY_DISC_DNS_SERVER='https://1.1.1.1/dns-query'
HY_DISC_PORT_HOP='20000-50000'
HY_DISC_EXPLICIT_SNI='0'
HY_DISC_ENTRIES='pool.example.net'
HY_DISC_MAX='16'
EOF
	chmod 600 "$(hysteria_discovery_file "$CFG")"

	printf '2001:db8:53::1\n' > "$(hysteria_tunnel_dns_file "$CFG")"

	hysteria_slot_yaml_from_template "$(hysteria_template_yaml "$CFG")" \
		"$(hysteria_slot_yaml "$CFG" 1)" "198.51.100.1:20000-50000" "pool.example.net" 0
	hysteria_slot_yaml_from_template "$(hysteria_template_yaml "$CFG")" \
		"$(hysteria_slot_yaml "$CFG" 2)" "198.51.100.2:20000-50000" "pool.example.net" 0
	hysteria_slot_yaml_from_template "$(hysteria_template_yaml "$CFG")" \
		"$(hysteria_slot_yaml "$CFG" 3)" "198.51.100.3:20000-50000" "pool.example.net" 0
}

echo "=== 1. Template slot YAML generation ==="
seed_bundle
chk "1a. server line updated from template" \
	"$(hysteria_server_of "$CFG" 1)" "198.51.100.1:20000-50000"
chk "1b. origin recorded in slot YAML" \
	"$(hysteria_origin_of "$CFG" 1)" "pool.example.net"
has "1c. default SNI injected inside existing tls block" \
	"$(tr '\n' ';' < "$(hysteria_slot_yaml "$CFG" 1)")" "tls:;  sni: 'pool.example.net';  pinSHA256: 'deadbeef';"

# Explicit SNI preserves configured SNI instead of injecting origin.
cat > "$BASE/tpl_explicit.yaml" <<'EOF'
server: '127.0.0.1:443'
tls:
  sni: 'custom.example.net'
EOF
hysteria_slot_yaml_from_template "$BASE/tpl_explicit.yaml" "$BASE/out_explicit.yaml" \
	"198.51.100.9:443" "pool.example.net" 1
lacks "1d. explicit SNI is not duplicated by origin" \
	"$(tr '\n' ';' < "$BASE/out_explicit.yaml")" "sni: 'pool.example.net'"

echo "=== 2. Reactive dead-slot refresh (in-tunnel DNS) ==="
seed_bundle
touch "$HY_TEST_DNS_FAIL"
hysteria_backoff_record "$CFG" 2 LINK_DOWN
if hysteria_disc_refresh_dead_slot "$CFG" 2 3 "$IFNAME"; then rc=0; else rc=1; fi
chk "2a. DNS failure leaves dead slot untouched (non-eviction)" \
	"$rc|$(hysteria_server_of "$CFG" 2)|$([ -f "$(hysteria_slot_backoff "$CFG" 2)" ] && echo kept)" \
	"1|198.51.100.2:20000-50000|kept"
has "2b. resolve-servers strictly bound to tunnel interface with tunnel DNS" \
	"$(cat "$RESOLVE_LOG")" "--dns-bind-interface $IFNAME --tunnel-dns 2001:db8:53::1"

# Dead slot whose IP is still in DNS is NOT swapped (no thrashing).
rm -f "$HY_TEST_DNS_FAIL" "$RESOLVE_LOG"
printf '198.51.100.1:20000-50000\tpool.example.net\n198.51.100.2:20000-50000\tpool.example.net\n198.51.100.9:20000-50000\tpool.example.net\n' > "$HY_TEST_DNS_OUT"
if hysteria_disc_refresh_dead_slot "$CFG" 2 3 "$IFNAME"; then rc=0; else rc=1; fi
chk "2c. dead slot still present in DNS stays on its IP" \
	"$rc|$(hysteria_server_of "$CFG" 2)" "1|198.51.100.2:20000-50000"
lacks "2d. unchanged DNS skips WAN --probe completely" "$(cat "$RESOLVE_LOG")" "--probe"

# Dead slot whose IP disappeared from DNS gets an unassigned new IP and clears backoff.
rm -f "$RESOLVE_LOG"
printf '198.51.100.1:20000-50000\tpool.example.net\n198.51.100.10:20000-50000\tpool.example.net\n198.51.100.11:20000-50000\tpool.example.net\n' > "$HY_TEST_DNS_OUT"
printf '198.51.100.11:20000-50000\tpool.example.net\n198.51.100.10:20000-50000\tpool.example.net\n198.51.100.1:20000-50000\tpool.example.net\n' > "$HY_TEST_PROBE_OUT"
hysteria_lasterr_write "$CFG" 2 LINK_DOWN "dead"
if hysteria_disc_refresh_dead_slot "$CFG" 2 3 "$IFNAME"; then rc=0; else rc=1; fi
chk "2e. dead slot removed from DNS is replaced with top probed unassigned IP" \
	"$rc|$(hysteria_server_of "$CFG" 2)|$([ -f "$(hysteria_slot_backoff "$CFG" 2)" ] && echo left || echo cleared)|$([ -f "$(hysteria_slot_lasterr "$CFG" 2)" ] && echo left || echo cleared)" \
	"0|198.51.100.11:20000-50000|cleared|cleared"
has "2f. probe call also binds DNS strictly to tunnel interface" \
	"$(grep -- '--probe' "$RESOLVE_LOG")" "--dns-bind-interface $IFNAME"

# Second simultaneous dead slot (slot 3) reuses the 20s probe cache and picks the OTHER unassigned IP (no duplicate).
rm -f "$RESOLVE_LOG"
if hysteria_disc_refresh_dead_slot "$CFG" 3 3 "$IFNAME"; then rc=0; else rc=1; fi
chk "2g. second dead slot reuses probe cache and picks distinct unassigned IP" \
	"$rc|$(hysteria_server_of "$CFG" 3)|$([ -s "$RESOLVE_LOG" ] && echo queried || echo cached)" \
	"0|198.51.100.10:20000-50000|cached"

echo "=== 3. Proactive 1-by-1 rolling rotation & safety guards ==="
seed_bundle
spawn_sleeper; P1="$SLEEPER_PID"
spawn_sleeper; P2="$SLEEPER_PID"
spawn_sleeper; P3="$SLEEPER_PID"
ln -s "$P1" "$(hysteria_claims_dir "$CFG")/1"
ln -s "$P2" "$(hysteria_claims_dir "$CFG")/2"
ln -s "$P3" "$(hysteria_claims_dir "$CFG")/3"
hysteria_state_write "$CFG" 1 "pid=$P1" "role=holder" "state=dialling"
printf 'state=up\n' > "$(hysteria_slot_client "$CFG" 1)"
hysteria_state_write "$CFG" 2 "pid=$P2" "role=member" "state=running" "joined=1"
hysteria_state_write "$CFG" 3 "pid=$P3" "role=member" "state=running" "joined=1"

# 3a. Steady state (DNS unchanged) -> 1 in-tunnel query, ZERO --probe calls, ZERO rotations.
printf '198.51.100.1:20000-50000\tpool.example.net\n198.51.100.2:20000-50000\tpool.example.net\n198.51.100.3:20000-50000\tpool.example.net\n' > "$HY_TEST_DNS_OUT"
hysteria_disc_maybe_rotate "$CFG" 3 "$IFNAME"
chk "3a. steady-state check runs 1 query without --probe and schedules no rotation" \
	"$(wc -l < "$RESOLVE_LOG" | tr -d ' ')|$(grep -c -- '--probe' "$RESOLVE_LOG" || true)|$([ -e "$(hysteria_slot_rotate "$CFG" 2)" ] && echo rot || echo none)" \
	"1|0|none"

# 3b. Before interval elapses, fast path skips without calling resolve-servers.
rm -f "$RESOLVE_LOG"
NOW=1010
hysteria_disc_maybe_rotate "$CFG" 3 "$IFNAME"
chk "3b. fast-path skips before check interval elapses" \
	"$([ -s "$RESOLVE_LOG" ] && echo ran || echo skipped)" "skipped"

# 3c. DNS failure during proactive check leaves all live links untouched.
NOW=1100
touch "$HY_TEST_DNS_FAIL"
hysteria_disc_maybe_rotate "$CFG" 3 "$IFNAME"
chk "3c. DNS outage never evicts or rotates live links" \
	"$([ -e "$(hysteria_slot_rotate "$CFG" 2)" ] || [ -e "$(hysteria_slot_rotate "$CFG" 3)" ] && echo rot || echo safe)|$(kill -0 "$P1" 2>/dev/null && echo holder_alive)" \
	"safe|holder_alive"

# 3d. DNS rotated, but strict QUIC probe fails -> keep healthy live links untouched.
rm -f "$HY_TEST_DNS_FAIL" "$RESOLVE_LOG"
touch "$HY_TEST_STRICT_FAIL"
printf '203.0.113.1:20000-50000\tpool.example.net\n203.0.113.2:20000-50000\tpool.example.net\n203.0.113.3:20000-50000\tpool.example.net\n' > "$HY_TEST_DNS_OUT"
NOW=1200
hysteria_disc_maybe_rotate "$CFG" 3 "$IFNAME"
chk "3d. unreachable new servers fail strict probe and do not disrupt live links" \
	"$([ -e "$(hysteria_slot_rotate "$CFG" 2)" ] && echo rot || echo safe)" "safe"
has "3e. proactive probe passes --probe --require-reachable" \
	"$(cat "$RESOLVE_LOG")" "--probe --require-reachable"

# 3f. Strict probe succeeds -> rotates ONLY ONE stale member slot (slot 2), leaving slot 3 and holder 1 untouched.
rm -f "$HY_TEST_STRICT_FAIL" "$RESOLVE_LOG"
NOW=1300
hysteria_disc_maybe_rotate "$CFG" 3 "$IFNAME"
chk "3f. rotates only first stale member slot (slot 2), leaving slot 3 and holder untouched" \
	"$([ -f "$(hysteria_slot_rotate "$CFG" 2)" ] && echo s2_rot)|$([ -f "$(hysteria_slot_rotate "$CFG" 3)" ] && echo s3_rot || echo s3_stay)|$(kill -0 "$P1" 2>/dev/null && echo p1_alive)" \
	"s2_rot|s3_stay|p1_alive"

# While slot 2 rotation is in flight, next tick does NOT start slot 3 yet.
NOW=1306
hysteria_disc_maybe_rotate "$CFG" 3 "$IFNAME"
chk "3g. waits while slot 2 rotation is still in flight" \
	"$([ -f "$(hysteria_slot_rotate "$CFG" 3)" ] && echo s3_rot || echo s3_wait)" "s3_wait"

# Apply slot 2 rotation and mark it joined -> next tick rotates slot 3 (still 1 at a time).
hysteria_disc_apply_rotate "$CFG" 2
rm -f "$(hysteria_slot_rotate "$CFG" 2)"
hysteria_disc_rotating_done "$CFG" 2
chk "3h. slot 2 updated to new IP 203.0.113.1" \
	"$(hysteria_server_of "$CFG" 2)" "203.0.113.1:20000-50000"

NOW=1312
hysteria_disc_maybe_rotate "$CFG" 3 "$IFNAME"
chk "3i. once slot 2 joins, slot 3 is rotated to distinct new IP 203.0.113.2" \
	"$(cat "$(hysteria_slot_rotate "$CFG" 3)" | cut -f1)|$(kill -0 "$P1" 2>/dev/null && echo p1_alive)" \
	"203.0.113.2:20000-50000|p1_alive"

# Apply slot 3 rotation and mark it joined -> now ONLY holder (slot 1) is stale while 2 members are up!
hysteria_disc_apply_rotate "$CFG" 3
rm -f "$(hysteria_slot_rotate "$CFG" 3)"
hysteria_disc_rotating_done "$CFG" 3

NOW=1320
hysteria_disc_maybe_rotate "$CFG" 3 "$IFNAME"
sleep 1
chk "3j. once all members are fresh, holder slot YAML is updated to 203.0.113.3 and old holder client is signalled" \
	"$(hysteria_server_of "$CFG" 1)|$(kill -0 "$P1" 2>/dev/null && echo alive || echo stopped)" \
	"203.0.113.3:20000-50000|stopped"

# 3k. Safety guard: if only 1 link is up (live_up < 2), never proactively drop the last live link.
seed_bundle
spawn_sleeper; P1="$SLEEPER_PID"
ln -s "$P1" "$(hysteria_claims_dir "$CFG")/1"
hysteria_state_write "$CFG" 1 "pid=$P1" "role=holder" "state=dialling"
printf 'state=up\n' > "$(hysteria_slot_client "$CFG" 1)"
printf '203.0.113.1:20000-50000\tpool.example.net\n' > "$HY_TEST_DNS_OUT"
NOW=1500
hysteria_disc_maybe_rotate "$CFG" 3 "$IFNAME"
chk "3k. single live link is never proactively dropped" \
	"$(hysteria_server_of "$CFG" 1)|$(kill -0 "$P1" 2>/dev/null && echo alive)" \
	"198.51.100.1:20000-50000|alive"

DONE=1
[ "$fail" = 0 ] && echo "PASS: all discovery-rotation checks passed" || echo "FAIL: one or more checks failed"
exit "$fail"
