#!/bin/sh
# Exercises the link status collector in files/hysteria-ppp-statuslib.
#
#   sh openwrt/net/hysteria2-ppp/tests/status.sh
#
# Runs anywhere with a POSIX shell. Like tests/claim-pool.sh it is worth running
# under more than one, because the collector reads its inputs with the shell's
# own parameter expansion and BusyBox ash is stricter than bash about several of
# the forms involved:
#
#   for sh in dash bash busybox\ sh; do $sh tests/status.sh; done
#
# Three of these guard things that would not merely misreport but would take the
# whole page down, or say the opposite of the truth:
#
#   Test 2  a server address containing a quote produces a document no parser
#           accepts. That does not corrupt one field, it blanks every interface
#           on the page including the ones that are fine -- and server addresses
#           are free-text operator strings that nothing validates.
#   Test 3  an interface name reaches a path. rpcd hands over whatever the ubus
#           request contained.
#   Test 5  a state file left behind by a previous claimant reports a link as
#           carrying traffic when the process that wrote it is long gone. That
#           residue is the ordinary case, not an edge one: once pppd exits, the
#           claim names a pid that answers nothing and clearing it belongs to the
#           reaper rather than to the supervisor that is dying.

SELF_DIR=$(dirname "$0")
FILES="$SELF_DIR/../files"

# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-common"
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-statuslib"
# The gate library, for the one question the collector asks of it: whether the
# handler a wait record names is still running setup for that interface.
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-dialgatelib"
# The validity check of a document, and the record of each one checked.
# shellcheck disable=SC1090,SC1091
. "$SELF_DIR/json-valid.sh"

BASE=$(mktemp -d) || exit 1
JSON_LOG=$(mktemp) || exit 1
trap 'rm -rf "$BASE" "$JSON_LOG"' EXIT

# The three entry points of the collector, as the cases call them: each one
# runs the shipped function and gives what it printed to the validity check.
# The record of the check is a file outside the scratch directory, because
# reset removes that directory, and section 24 reads the record.
status_json()     { json_checked hysteria_status_json "$@"; }
status_one_json() { json_checked hysteria_status_one_json "$@"; }
status_all_json() { json_checked hysteria_status_all_json "$@"; }

# The dial gate's paths, which are the one group here that does not come from an
# overridable function. hysteria-ppp-common says why where it defines
# them: the sweeper finds held interfaces by globbing the directory, so a test
# that redirected the paths one function at a time would leave the glob pointing
# at the live /var/run. Set to the same scratch directory hysteria_status_run_dir
# below returns, because on a router they are the same directory. Never set in
# production.
HYSTERIA_TEST_RUN_DIR="$BASE"
export HYSTERIA_TEST_RUN_DIR

# Everything the collector reads, redirected into a scratch directory. Every
# function under test is the real one; only where it looks changes.
hysteria_status_run_dir() { echo "$BASE"; }
hysteria_claims_dir()     { echo "$BASE/hysteria-$1.claims"; }
hysteria_rotor_file()     { echo "$BASE/hysteria-$1.rotor"; }
hysteria_meta_file()      { echo "$BASE/hysteria-$1.meta"; }
hysteria_gate_file()      { echo "$BASE/hysteria-$1.bundle"; }
hysteria_sup_pid()        { echo "$BASE/hysteria-$1-sup$2.pid"; }
hysteria_slot_yaml()      { echo "$BASE/hysteria-$1-$2.yaml"; }
hysteria_slot_state()     { echo "$BASE/hysteria-$1-$2.state"; }
hysteria_slot_client()    { echo "$BASE/hysteria-$1-$2.client"; }
hysteria_slot_lasterr()   { echo "$BASE/hysteria-$1-$2.lasterr"; }
hysteria_slot_bytes()     { echo "$BASE/hysteria-$1-$2.bytes"; }

# Frozen, so that an ageing test is a test rather than a race with the clock.
NOW=100000
hysteria_uptime() { echo "$NOW"; }

# Driven rather than read from /sys: the suite has no interface to point at.
DEVICE_UP=1
hysteria_status_device_up() { [ "$DEVICE_UP" = 1 ]; }

# The same, for the bundle device's kernel counters. DEVICE_STATS empty is the
# case where the device exists but the statistics directory cannot be read, which
# has to leave the fields out rather than emit an empty one.
DEVICE_STATS=1
hysteria_status_device_stat() {
	[ "$DEVICE_STATS" = 1 ] || return 1
	case "$2" in
	rx_bytes) printf '4096' ;;
	tx_bytes) printf '2048' ;;
	rx_packets) printf '40' ;;
	tx_packets) printf '20' ;;
	*) return 1 ;;
	esac
}

# The MTU the kernel has for the device. Empty is a device whose MTU cannot be
# read, which has to leave the field out.
DEVICE_MTU=""
hysteria_status_device_mtu() {
	[ -n "$DEVICE_MTU" ] || return 1
	printf '%s' "$DEVICE_MTU"
}

# The key of a client configuration is made with md5sum, which a router always
# has. A development machine can lack the command, so it is replaced there by
# one that gives a digest of the same kind.
if ! command -v md5sum >/dev/null 2>&1; then
	if command -v md5 >/dev/null 2>&1; then
		md5sum() { md5 -q; }
	else
		md5sum() { cksum | awk '{ printf "%08x%08x\n", $1, $2 }'; }
	fi
fi

CFG=wan
fail=0

chk() {
	if [ "$2" = "$3" ]; then
		echo "  ok   $1"
	else
		echo "  FAIL $1: got '$2' want '$3'"
		fail=1
	fi
}

# The state of one link, pulled back out of the document. Enough of a reader for
# a test; the shipped CLI does the same thing for the same reason.
link_state() {
	printf '%s' "$1" | sed -n "s/.*\"slot\":$2,\\([^}]*\\).*/\\1/p" |
		sed -n 's/.*"state":"\([a-z]*\)".*/\1/p'
}

# An interface-level field, read from the document down to the links array.
#
# Scoped rather than matched across the whole of it, because this sed is greedy
# and returns the LAST match in what it is given -- and a link now carries
# rx_bytes and tx_bytes under the same names the interface does. Unscoped, an
# assertion about the interface's counters would be satisfied by a link's, and
# would pass just as happily if the collector emitted no interface counters at
# all. The shipped CLI scopes the same way and for the same reason.
top() {
	printf '%s' "${1%%'"links":'*}" | sed -n "s/.*\"$2\":\\([0-9a-z\"]*\\).*/\\1/p" | tr -d '"'
}

reset() {
	rm -rf "$BASE"
	mkdir -p "$BASE" "$(hysteria_claims_dir "$CFG")"
	DEVICE_UP=1
	{
		echo "ifname=hy-wan"
		echo "multilink=1"
		echo "slots=3"
		echo "mtu=1399"
		echo "bundle_mtu=1393"
		echo "bundle=hysteria-wan"
	} > "$(hysteria_meta_file "$CFG")"
	: > "$(hysteria_gate_file "$CFG")"
	local n=1
	while [ "$n" -le 3 ]; do
		echo "server: 'srv$n.example.com:443'" > "$(hysteria_slot_yaml "$CFG" "$n")"
		n=$((n + 1))
	done
}

# A slot held by this shell -- a pid that is certainly alive -- carrying traffic.
seed_carrying() {
	local n="$1" role="${2:-member}"
	ln -sfn "$$" "$(hysteria_claims_dir "$CFG")/$n"
	{
		echo "pid=$$"
		echo "role=$role"
		echo "state=running"
		echo "since=$((NOW - 600))"
		echo "joined=1"
		echo "join_by=link-attached"
	} > "$(hysteria_slot_state "$CFG" "$n")"
	echo "state=up" > "$(hysteria_slot_client "$CFG" "$n")"
}

# What a slot's client publishes about what it carried.
seed_bytes() {
	local n="$1" rx="$2" tx="$3" hist="${4:-10:20,30:40}"
	{
		echo "pid=$$"
		echo "rx=$rx"
		echo "tx=$tx"
		echo "rxpkts=7"
		echo "txpkts=3"
		echo "for=600"
		echo "histstep=1000"
		echo "hist=$hist"
	} > "$(hysteria_slot_bytes "$CFG" "$n")"
}

# One link's field, pulled back out of the document. Scoped to the slot rather
# than matched across the whole string, because several links carry the same key
# and a greedy match would report the last one for every row.
link_field() {
	printf '%s' "$1" | sed -n "s/.*\"slot\":$2,\([^{}]*\).*/\1/p" |
		sed -n "s/.*\"$3\":\([0-9]*\).*/\1/p"
}

# --- 1. the ordinary bundle -------------------------------------------------

reset
seed_carrying 1 holder
seed_carrying 2
doc=$(status_json "$CFG")
chk "1a. a joined link is carrying" "$(link_state "$doc" 1)" "carrying"
chk "1b. links_up counts only what is up" "$(top "$doc" links_up)" "2"
chk "1c. an unclaimed slot is idle" "$(link_state "$doc" 3)" "idle"
chk "1d. bundle_state is formed" "$(top "$doc" bundle_state)" "formed"
chk "1e. for is derived from since" \
	"$(printf '%s' "$doc" | sed -n 's/.*"for":\([0-9]*\).*/\1/p' | head -1)" "600"

# --- 2. a server address that would break the document ----------------------

reset
printf 'server: %s\n' "\"ev'il\\\\srv\".example.com:443" > "$(hysteria_slot_yaml "$CFG" 1)"
seed_carrying 1
doc=$(status_json "$CFG")
# Every quote inside the value must be preceded by a backslash, and every
# backslash doubled. Checked by counting: an unescaped quote closes the string
# early and the rest of the object becomes syntax.
bad=$(printf '%s' "$doc" | sed -n 's/.*"server":"\([^,]*\)".*/\1/p' |
	sed -e 's/\\\\//g' -e 's/\\"//g' | tr -cd '"\\')
chk "2a. quotes and backslashes in a server address are escaped" "$bad" ""
chk "2b. the document still parses as one link" "$(link_state "$doc" 1)" "carrying"

# --- 3. names that reach a path ---------------------------------------------

reset
if hysteria_status_json "../../etc/passwd" >/dev/null 2>&1; then
	chk "3a. a traversing interface name is refused" "accepted" "refused"
else
	echo "  ok   3a. a traversing interface name is refused"
fi
if hysteria_status_json "wan;reboot" >/dev/null 2>&1; then
	chk "3b. a name with a metacharacter is refused" "accepted" "refused"
else
	echo "  ok   3b. a name with a metacharacter is refused"
fi
if hysteria_status_json "" >/dev/null 2>&1; then
	chk "3c. an empty name is refused" "accepted" "refused"
else
	echo "  ok   3c. an empty name is refused"
fi

# --- 4. the join verdict is never guessed -----------------------------------

reset
seed_carrying 1
# The verdict left open: an unrecognised pppd never writes either marker.
{
	echo "pid=$$"
	echo "role=member"
	echo "state=dialling"
	echo "since=$((NOW - 60))"
} > "$(hysteria_slot_state "$CFG" 1)"
doc=$(status_json "$CFG")
chk "4a. transport up with no verdict is connected, not carrying" \
	"$(link_state "$doc" 1)" "connected"

# Refused by the bundle: authenticated, then turned away. The state that used to
# be indistinguishable from working.
{
	echo "pid=$$"
	echo "role=member"
	echo "state=refused"
	echo "since=$((NOW - 60))"
	echo "joined=0"
} > "$(hysteria_slot_state "$CFG" 1)"
doc=$(status_json "$CFG")
chk "4b. a refused join is refused, not carrying" "$(link_state "$doc" 1)" "refused"

# --- 5. residue from a previous claimant ------------------------------------

reset
seed_carrying 1
# The claim moves to somebody else while the old state file is still there.
ln -sfn 999998 "$(hysteria_claims_dir "$CFG")/1"
doc=$(status_json "$CFG")
chk "5a. state whose pid disagrees with the claim is not believed" \
	"$(link_state "$doc" 1)" "idle"

reset
seed_carrying 1
# The claim itself names a process that no longer exists, which is what a slot
# looks like between a pppd exiting and the pool reaping it.
ln -sfn 999999 "$(hysteria_claims_dir "$CFG")/1"
doc=$(status_json "$CFG")
chk "5b. a dead claim is not a carrying link" "$(link_state "$doc" 1)" "idle"
chk "5c. links_up excludes it" "$(top "$doc" links_up)" "0"

# --- 6. why a server is not carrying ----------------------------------------

reset
{
	echo "code=LNS_UNREACHABLE"
	echo "at=$((NOW - 120))"
	echo "detail=no LNS answered"
} > "$(hysteria_slot_lasterr "$CFG" 3)"
doc=$(status_json "$CFG")
chk "6a. a recent failure makes an idle slot retrying" "$(link_state "$doc" 3)" "retrying"

# A reason that waiting cannot fix is not "retrying" -- netifd has already
# stopped, and saying otherwise is a plain untruth.
echo "code=AUTH_FAILED
at=$((NOW - 120))" > "$(hysteria_slot_lasterr "$CFG" 3)"
doc=$(status_json "$CFG")
chk "6b. a permanent reason is blocked, not retrying" "$(link_state "$doc" 3)" "blocked"

# Old enough not to be the current explanation any more.
echo "code=LNS_UNREACHABLE
at=$((NOW - 100000))" > "$(hysteria_slot_lasterr "$CFG" 3)"
doc=$(status_json "$CFG")
chk "6c. a stale failure is forgotten" "$(link_state "$doc" 3)" "idle"

# A server that is carrying now is not described by why it failed before.
reset
seed_carrying 2
echo "code=LNS_UNREACHABLE
at=$((NOW - 60))" > "$(hysteria_slot_lasterr "$CFG" 2)"
doc=$(status_json "$CFG")
chk "6d. a carrying link keeps its state despite an old failure" \
	"$(link_state "$doc" 2)" "carrying"

# --- 7. the bundle as a whole -----------------------------------------------

reset
rm -f "$(hysteria_gate_file "$CFG")"
doc=$(status_json "$CFG")
chk "7a. device up with no gate means the peer refused multilink" \
	"$(top "$doc" bundle_state)" "refused"

reset
DEVICE_UP=0
doc=$(status_json "$CFG")
chk "7b. no device means the bundle is down" "$(top "$doc" bundle_state)" "down"

# A gate file left behind by a holder that was killed outright must not be read
# as a live bundle. This is the case the members' own gate check exists for.
reset
DEVICE_UP=0
doc=$(status_json "$CFG")
chk "7c. a stale gate without a device is not a formed bundle" \
	"$(top "$doc" bundle_state)" "down"

# --- 8. single-server interfaces --------------------------------------------

reset
rm -rf "$(hysteria_claims_dir "$CFG")"
rm -f "$(hysteria_gate_file "$CFG")"
{
	echo "ifname=hy-wan"
	echo "multilink=0"
	echo "slots=1"
	echo "mtu=1399"
	echo "servers_ignored=2"
} > "$(hysteria_meta_file "$CFG")"
doc=$(status_json "$CFG")
chk "8a. no pool and a live device reads as connected" "$(link_state "$doc" 1)" "connected"
chk "8b. bundle_state is off" "$(top "$doc" bundle_state)" "off"
chk "8c. servers configured but unused are still counted" \
	"$(top "$doc" servers_ignored)" "2"

# --- 9. a slot count out of a file is input, not fact ------------------------

# "sed -i" is not portable -- GNU takes no argument, BSD requires one -- and this
# suite is meant to run under whatever is to hand.
meta_slots() {
	local file
	file=$(hysteria_meta_file "$CFG")
	sed "s/^slots=.*/slots=$1/" "$file" > "$BASE/m"
	mv "$BASE/m" "$file"
}

reset
meta_slots 9999
doc=$(status_json "$CFG")
chk "9a. an absurd slot count is clamped" "$(top "$doc" links_configured)" "16"

reset
meta_slots banana
doc=$(status_json "$CFG")
chk "9b. a non-numeric slot count falls back to one" \
	"$(top "$doc" links_configured)" "1"

# --- 10. recording why a server failed ---------------------------------------

# The reason a link ended is written by hysteria_lasterr_write, and for most
# failures there is no detail to go with the code: only an LNS-supplied message
# fills that field, so a dial that simply timed out has a code and nothing else.
# That was exactly the case the writer used to discard -- a trailing
# "[ -n "$detail" ] && printf" made the whole write group report failure, and the
# temporary file was deleted rather than renamed. A server failing every 36
# seconds for an hour showed a blank reason on the page.
reset
hysteria_lasterr_write "$CFG" 2 "LINK_DOWN" ""
chk "10a. a reason with no detail is still recorded" \
	"$(sed -n 's/^code=//p' "$(hysteria_slot_lasterr "$CFG" 2)" 2>/dev/null)" "LINK_DOWN"

hysteria_lasterr_write "$CFG" 3 "LNS_UNREACHABLE" "no LNS answered"
chk "10b. a reason with detail keeps the detail" \
	"$(sed -n 's/^detail=//p' "$(hysteria_slot_lasterr "$CFG" 3)" 2>/dev/null)" "no LNS answered"

# And it has to reach the page, not just the disk.
reset
hysteria_lasterr_write "$CFG" 3 "LINK_DOWN" ""
doc=$(status_json "$CFG")
chk "10c. a detail-less failure surfaces as retrying" "$(link_state "$doc" 3)" "retrying"

# --- 11. an interface that was never set up ---------------------------------

reset
rm -f "$(hysteria_meta_file "$CFG")"
if hysteria_status_json "$CFG" >/dev/null 2>&1; then
	chk "11a. an interface with no meta file fails" "succeeded" "failed"
else
	echo "  ok   11a. an interface with no meta file fails"
fi

# --- 12. what each server carried -------------------------------------------

# The figures a bundle has no other source for. The kernel keeps byte counters on
# the bundle unit and none at all on a member channel, so if these do not come
# from the clients they do not exist.
reset
seed_carrying 1 holder
seed_carrying 2
seed_bytes 1 111111 222
seed_bytes 2 333 444
doc=$(status_json "$CFG")
chk "12a. a link reports what it carried" "$(link_field "$doc" 1 rx_bytes)" "111111"
chk "12b. and in the other direction" "$(link_field "$doc" 1 tx_bytes)" "222"
chk "12c. each link reports its own figure" "$(link_field "$doc" 2 rx_bytes)" "333"
chk "12d. packets come through too" "$(link_field "$doc" 1 rx_packets)" "7"
chk "12e. the sample step is published" "$(link_field "$doc" 1 hist_step_ms)" "1000"
chk "12f. the rate series is passed through verbatim" \
	"$(printf '%s' "$doc" | sed -n 's/.*"slot":1,\([^{}]*\).*/\1/p' |
		sed -n 's/.*"hist":"\([^"]*\)".*/\1/p')" "10:20,30:40"

# A link that never came up publishes nothing, and the collector must not invent
# a zero for it: zero is a claim that the link carried nothing, and the truth is
# that there is no link to ask.
chk "12g. a link with no client file reports no figure" "$(link_field "$doc" 3 rx_bytes)" ""

# --- 13. a byte file left behind by a dead claimant --------------------------

# The same residue problem as test 5, on the file that would be read as the
# current throughput of a server that is not connected at all.
reset
seed_carrying 1
seed_bytes 1 999999 888888
# The claim now names somebody else, so the slot's whole session record is stale.
ln -sfn 999999 "$(hysteria_claims_dir "$CFG")/1"
doc=$(status_json "$CFG")
chk "13a. a stale byte file is discarded" "$(link_field "$doc" 1 rx_bytes)" ""
chk "13b. and the link is not reported as carrying" "$(link_state "$doc" 1)" "idle"

# --- 13b. a byte file whose session never came up ----------------------------

# The gap the claim check cannot see. .state and .client are rewritten by every
# attempt, so a stale one is replaced as soon as a new process claims the slot --
# but .bytes is only written once a session comes up, so a client that claims the
# slot and then fails its handshake for ten minutes leaves its predecessor's file
# underneath a claim that is genuinely current. Without a second gate the row
# would report a dialling link as carrying the traffic the last one carried.
reset
seed_bytes 1 777777 666666
ln -sfn "$$" "$(hysteria_claims_dir "$CFG")/1"
{
	echo "pid=$$"
	echo "role=holder"
	echo "state=dialling"
	echo "since=$((NOW - 30))"
} > "$(hysteria_slot_state "$CFG" 1)"
doc=$(status_json "$CFG")
chk "13c. a link that is not up reports no figure" "$(link_field "$doc" 1 rx_bytes)" ""
chk "13d. and is still reported as dialling" "$(link_state "$doc" 1)" "dialling"

# --- 14. a byte file that is not a number ------------------------------------

# The one place text from a file leaves this collector as a JSON number. An
# unchecked value puts a bare word where a number belongs, which does not corrupt
# one field -- it makes the whole document unparseable and blanks every interface
# on the page.
reset
seed_carrying 1
{
	echo "pid=$$"
	echo "rx=; DROP TABLE"
	echo "tx=12"
} > "$(hysteria_slot_bytes "$CFG" 1)"
doc=$(status_json "$CFG")
chk "14a. a non-numeric byte count is dropped" "$(link_field "$doc" 1 rx_bytes)" ""
chk "14b. the numeric field beside it survives" "$(link_field "$doc" 1 tx_bytes)" "12"
chk "14c. and the document still parses" "$(link_state "$doc" 1)" "carrying"

# --- 15. the bundle device's own counters ------------------------------------

# What Network -> Interfaces shows for this interface. One netdev per bundle, so
# this is the sum of every link and belongs at the top level rather than in a row.
reset
seed_carrying 1 holder
doc=$(status_json "$CFG")
chk "15a. the interface reports its own RX" "$(top "$doc" rx_bytes)" "4096"
chk "15b. and its own TX" "$(top "$doc" tx_bytes)" "2048"
chk "15c. and packets" "$(top "$doc" rx_packets)" "40"

# A device that is down has no counters to report, and a zero would read as an
# interface that is up and carrying nothing.
reset
DEVICE_UP=0
doc=$(status_json "$CFG")
chk "15d. a down interface reports no counters" "$(top "$doc" rx_bytes)" ""

# Nor may an unreadable statistics directory produce an empty field.
reset
DEVICE_STATS=0
doc=$(status_json "$CFG")
chk "15e. unreadable statistics leave the fields out" "$(top "$doc" rx_bytes)" ""
chk "15f. and the document still parses" "$(top "$doc" bundle_state)" "formed"

# --- 16. the connectivity dial gate ------------------------------------------
#
# The gate holds an interface DOWN, and it only ever holds one that is already
# down, so by the time a hold stands the teardown has removed the meta file this
# collector keys off. That is why section 17 below is the part that matters:
# without an entry conjured for a held interface, the whole-router document has
# nothing in it at all and the page says no Hysteria interface is running -- to
# an operator who arrived there by following a "held back" error from the
# interface page.
#
# 16e to 16i are the same class as test 14. These files are written by a process
# that an upgrade may since have replaced, and a value that is not the shape
# assumed does not spoil one field: it makes the document unparseable and blanks
# every interface on the page.
#
# Section 18 is the other way the gate keeps an interface from dialling: its
# protocol handler waits before it dials. Section 19 is the list of names and
# the document for a name nothing is known about.

# One field out of the gate object, scoped to it rather than matched across the
# whole document, for the same reason top() is scoped: "for" is a key every link
# has one of, and a greedy match would find a link's.
gate_field() {
	printf '%s' "$1" | sed -n 's/.*"gate":{\([^}]*\)}.*/\1/p' |
		sed -n "s/.*\"$2\":\([0-9a-z\"]*\).*/\1/p" | tr -d '"'
}

# One interface's object out of the whole-router document. Split on the key that
# opens each of them rather than on "},{", which also separates two links.
iface_obj() {
	printf '%s' "$1" | sed -e 's/},{"interface"/}\
{"interface"/g' | sed -n "/\"interface\":\"$2\"/p"
}

# A hold record as the gate writes it: the uplink that governs the hold, empty
# for the rollup; when that uplink entered the state, which the rollup has no
# figure for; and when the hold was taken.
seed_hold() {
	local name="$1" uplink="$2" since="$3" at="${4-$3}"
	{
		echo "uplink=$uplink"
		echo "since=$since"
		echo "at=$at"
	} > "$(hysteria_dialgate_file "$name")"
}

# A wait record as the handler writes it, and the process it names. /proc is a
# scratch directory so that the shipped test of a command line is what runs; a
# handler is seeded the way netifd starts one.
hysteria_dialgate_proc_dir() { echo "$BASE/proc"; }
seed_wait() {
	local name="$1" pid="$2" uplink="$3" state="$4" since="$5"
	{
		echo "pid=$pid"
		echo "uplink=$uplink"
		echo "state=$state"
		echo "since=$since"
	} > "$(hysteria_dialgate_wait_file "$name")"
}
seed_handler() {
	mkdir -p "$BASE/proc/$1"
	printf '%s\000' /bin/sh ./hysteria.sh hysteria setup "$2" '{"proto":"hysteria"}' \
		> "$BASE/proc/$1/cmdline"
}
HANDLER=4242

# A router where the gate is holding nothing says nothing about it, rather than
# carrying an object on every interface to report that nothing happened.
reset
seed_carrying 1 holder
doc=$(status_json "$CFG")
chk "16a. no gate record means no gate field" "$(gate_field "$doc" held)" ""
chk "16a2. and an interface whose device exists is up" "$(top "$doc" state)" "up"

# An interface that is set up and is also being held, which is the window in
# which both are true: netifd is tearing it down and the gate has taken the hold.
reset
seed_hold "$CFG" wan $((NOW - 600)) $((NOW - 60))
doc=$(status_json "$CFG")
chk "16b. a standing hold is reported" "$(gate_field "$doc" held)" "true"
chk "16c. as following a named uplink" "$(gate_field "$doc" follows)" "uplink"
chk "16c2. with the uplink it is waiting on" "$(gate_field "$doc" uplink)" "wan"
chk "16d. and how long the hold has stood, from when it was taken" \
	"$(gate_field "$doc" for)" "60"
chk "16d2. the device is still there, so the interface is up" \
	"$(top "$doc" state)" "up"

# The same record once the device has gone.
DEVICE_UP=0
doc=$(status_json "$CFG")
chk "16d3. with no device the interface is held, not down" \
	"$(top "$doc" state)" "held"
chk "16d4. and the device flag says so separately" "$(top "$doc" up)" "false"

# No device and no gate record is the plain case.
reset
DEVICE_UP=0
doc=$(status_json "$CFG")
chk "16d5. with no device and no gate record the interface is down" \
	"$(top "$doc" state)" "down"

# A time that is not a number. Emitting it bare would put a word where JSON
# expects a number and blank the page, and a zero in its place would say the
# hold was taken this second.
reset
seed_hold "$CFG" wan $((NOW - 600)) "soon"
doc=$(status_json "$CFG")
chk "16e. a non-numeric time leaves the duration out" "$(gate_field "$doc" for)" ""
chk "16f. while the hold itself is still reported" "$(gate_field "$doc" held)" "true"
chk "16g. and the document still parses" "$(top "$doc" bundle_state)" "formed"

# A time that is later than now is no better known than one that is not a number.
reset
seed_hold "$CFG" wan $((NOW - 600)) $((NOW + 5))
doc=$(status_json "$CFG")
chk "16g2. a time in the future leaves the duration out" "$(gate_field "$doc" for)" ""

# An uplink name that is not one. It reaches this document as a string, and a
# quote in it closes that string early and turns the rest of the object into
# syntax.
reset
seed_hold "$CFG" 'ev"il' $((NOW - 60))
doc=$(status_json "$CFG")
chk "16h. an uplink name that is not a name is dropped" "$(gate_field "$doc" uplink)" ""
chk "16h2. and the record is not said to follow anything" \
	"$(gate_field "$doc" follows)" ""
chk "16h3. while the hold is still reported" "$(gate_field "$doc" held)" "true"
chk "16i. and the document still parses" "$(top "$doc" bundle_state)" "formed"

# A hold on the rollup. The record spells it as no uplink, and that is a fact
# about the hold rather than a name that is missing.
reset
seed_hold "$CFG" "" "" $((NOW - 60))
doc=$(status_json "$CFG")
chk "16j. an empty uplink is the rollup over every uplink" \
	"$(gate_field "$doc" follows)" "any"
chk "16k. and no uplink is named" "$(gate_field "$doc" uplink)" ""
chk "16l. the duration does not depend on the uplink's own start time" \
	"$(gate_field "$doc" for)" "60"

# A record with nothing in it is still netifd holding the interface down.
reset
: > "$(hysteria_dialgate_file "$CFG")"
doc=$(status_json "$CFG")
chk "16m. an empty record is still a hold" "$(gate_field "$doc" held)" "true"
chk "16n. that follows nothing this document can name" \
	"$(gate_field "$doc" follows)" ""
chk "16o. for a time that is not known" "$(gate_field "$doc" for)" ""

# --- 17. a held interface has no meta file ----------------------------------
#
# The case the whole gate collector exists for. The gate never holds an interface
# that is up, and teardown removes the meta file before the hold is taken, so a
# held interface is invisible to hysteria_status_interfaces by construction.

reset
rm -f "$(hysteria_meta_file "$CFG")"
seed_hold "$CFG" wan $((NOW - 60))
if hysteria_status_json "$CFG" >/dev/null 2>&1; then
	chk "17a. the per-interface document still refuses a missing meta file" \
		"succeeded" "failed"
else
	echo "  ok   17a. the per-interface document still refuses a missing meta file"
fi

all=$(status_all_json)
chk "17b. the whole-router document still names the held interface" \
	"$(printf '%s' "$all" | sed -n 's/.*"interface":"\([a-z]*\)".*/\1/p')" "$CFG"
obj=$(iface_obj "$all" "$CFG")
chk "17c. and says it is not up" \
	"$(printf '%s' "$obj" | sed -n 's/.*"up":\([a-z]*\).*/\1/p')" "false"
chk "17c2. and that it is held, which is not the same as down" \
	"$(top "$obj" state)" "held"
chk "17d. and carries the hold" "$(gate_field "$obj" held)" "true"
chk "17e. and the uplink to name in the banner" "$(gate_field "$obj" uplink)" "wan"
chk "17e2. the document for that one name is the same object" \
	"{\"interfaces\":[$(status_one_json "$CFG")]}" "$all"

# The two loops must not both claim the same interface: one row per interface, or
# the page draws two cards for one name.
reset
seed_hold "$CFG" wan $((NOW - 60))
all=$(status_all_json)
chk "17f. an interface with both a meta file and a hold appears once" \
	"$(printf '%s' "$all" | sed -e 's/},{"interface"/}\
{"interface"/g' | grep -c '"interface"')" "1"
chk "17g. and it is the full document rather than the gate-only one" \
	"$(top "$all" bundle_state)" "formed"

# An interface with no meta file and no hold conjures nothing at all.
reset
rm -f "$(hysteria_meta_file "$CFG")"
all=$(status_all_json)
chk "17h. an interface that is merely down conjures no entry" "$all" '{"interfaces":[]}'

# --- 18. a protocol handler that waits before it dials -----------------------
#
# The ordinary state of a gated interface on a network that is not confirmed
# working. The handler waits before it has written a meta file, so without the
# wait record the collector has nothing on this interface at all -- and netifd
# shows it only as pending.

reset
rm -f "$(hysteria_meta_file "$CFG")"
seed_wait "$CFG" "$HANDLER" wan portal $((NOW - 30))
seed_handler "$HANDLER" "$CFG"
doc=$(status_one_json "$CFG")
chk "18a. a waiting handler is reported as waiting" "$(top "$doc" state)" "waiting"
chk "18b. the interface is not up" "$(top "$doc" up)" "false"
chk "18c. and it is not a hold" "$(gate_field "$doc" held)" "false"
chk "18d. it follows the uplink the handler named" \
	"$(gate_field "$doc" follows)/$(gate_field "$doc" uplink)" "uplink/wan"
chk "18e. with the last verdict the handler read" "$(gate_field "$doc" verdict)" "portal"
chk "18f. and how long it has waited" "$(gate_field "$doc" for)" "30"
chk "18g. the whole-router document carries the same object" \
	"$(status_all_json)" "{\"interfaces\":[$doc]}"

# The rollup, before the handler has read a verdict or noted when it began.
# Neither figure is known, and neither may be made up: a zero would say the
# wait began this second.
reset
rm -f "$(hysteria_meta_file "$CFG")"
seed_wait "$CFG" "$HANDLER" "" "" ""
seed_handler "$HANDLER" "$CFG"
doc=$(status_one_json "$CFG")
chk "18h. an empty uplink is the rollup over every uplink" \
	"$(gate_field "$doc" follows)" "any"
chk "18i. and no uplink is named" "$(gate_field "$doc" uplink)" ""
chk "18j. a verdict not read yet is left out" "$(gate_field "$doc" verdict)" ""
chk "18k. and so is a duration with no start" "$(gate_field "$doc" for)" ""
chk "18l. while the wait itself is still reported" "$(top "$doc" state)" "waiting"
chk "18m. the whole object, with nothing standing in for what is not known" \
	"$doc" "{\"interface\":\"$CFG\",\"up\":false,\"state\":\"waiting\",\"gate\":{\"held\":false,\"follows\":\"any\"}}"

# Values that are not what the handler writes. Each reaches the document as a
# string or a number, and none may be allowed to break it.
reset
rm -f "$(hysteria_meta_file "$CFG")"
seed_wait "$CFG" "$HANDLER" 'ev"il' 'Por"tal' "soon"
seed_handler "$HANDLER" "$CFG"
doc=$(status_one_json "$CFG")
chk "18n. a record with no usable value is still a wait and nothing more" \
	"$doc" "{\"interface\":\"$CFG\",\"up\":false,\"state\":\"waiting\",\"gate\":{\"held\":false}}"

# A record whose handler is gone. netifd kills a handler with a signal no trap
# sees, so the record outlives it, and a reader that believed the file would
# show an interface as waiting for ever.
reset
rm -f "$(hysteria_meta_file "$CFG")"
seed_wait "$CFG" "$HANDLER" wan portal $((NOW - 30))
chk "18o. a record whose handler is gone is not a wait" \
	"$(status_one_json "$CFG")" "{\"interface\":\"$CFG\",\"state\":\"unknown\"}"
chk "18p. and lists nothing" "$(status_all_json)" '{"interfaces":[]}'

# The pid is alive but is setting up a different interface: a recycled pid, or a
# record copied from somewhere else.
reset
rm -f "$(hysteria_meta_file "$CFG")"
seed_wait "$CFG" "$HANDLER" wan portal $((NOW - 30))
seed_handler "$HANDLER" other
chk "18q. a handler for another interface is not this one's wait" \
	"$(status_one_json "$CFG")" "{\"interface\":\"$CFG\",\"state\":\"unknown\"}"

# A hold record beside a live wait. A handler running setup proves netifd is not
# holding the interface, so the wait is what is true.
reset
rm -f "$(hysteria_meta_file "$CFG")"
seed_hold "$CFG" wan $((NOW - 600)) $((NOW - 60))
seed_wait "$CFG" "$HANDLER" "" limited $((NOW - 10))
seed_handler "$HANDLER" "$CFG"
doc=$(status_one_json "$CFG")
chk "18r. a live wait wins over a hold record" \
	"$(top "$doc" state)/$(gate_field "$doc" held)/$(gate_field "$doc" follows)/$(gate_field "$doc" for)" \
	"waiting/false/any/10"

# And once the handler has gone the hold record is what is left.
rm -rf "$BASE/proc"
doc=$(status_one_json "$CFG")
chk "18s. with the handler gone the hold is reported" \
	"$(top "$doc" state)/$(gate_field "$doc" held)/$(gate_field "$doc" for)" \
	"held/true/60"

# A redial: the meta file of the last session can still be there while the
# handler waits. The full document is the one printed, and it says waiting.
reset
DEVICE_UP=0
seed_wait "$CFG" "$HANDLER" wan limited $((NOW - 5))
seed_handler "$HANDLER" "$CFG"
doc=$(status_one_json "$CFG")
chk "18t. an interface with a meta file and no device says waiting too" \
	"$(top "$doc" state)" "waiting"
chk "18u. in the full document" "$(top "$doc" bundle_state)" "down"
chk "18v. with the gate object in it" \
	"$(gate_field "$doc" held)/$(gate_field "$doc" verdict)/$(gate_field "$doc" for)" \
	"false/limited/5"
chk "18w. and its braces balance" \
	"$(printf '%s' "$doc" | tr -cd '{' | wc -c | tr -d ' ')" \
	"$(printf '%s' "$doc" | tr -cd '}' | wc -c | tr -d ' ')"

# --- 19. which interfaces there is something to say about --------------------
#
# Three sources, because a waiting and a held interface have no meta file: the
# ones set up, then the ones that wait, then the ones held. One name each.

reset
seed_wait hyena "$HANDLER" wan portal $((NOW - 30))
seed_handler "$HANDLER" hyena
seed_hold hyena wan $((NOW - 60))
seed_hold zebra "" "" $((NOW - 60))
seed_wait ghost 4343 wan portal $((NOW - 30))
chk "19a. set up, then waiting, then held, each once" \
	"$(hysteria_status_names | tr '\n' ' ')" "$CFG hyena zebra "
all=$(status_all_json)
chk "19b. the whole-router document has one object for each" \
	"$(printf '%s' "$all" | sed -e 's/},{"interface"/}\
{"interface"/g' | grep -c '"interface"')" "3"
chk "19c. the waiting one says waiting" \
	"$(top "$(iface_obj "$all" hyena)" state)" "waiting"
chk "19d. and the held one says held" \
	"$(top "$(iface_obj "$all" zebra)" state)" "held"

# A name nothing is known about. Not "down": nothing here can tell an interface
# that is down from one that does not exist.
reset
chk "19e. a name with nothing on record is unknown" \
	"$(hysteria_status_one_json nothing)" '{"interface":"nothing","state":"unknown"}'
if hysteria_status_one_json 'ev"il' >/dev/null 2>&1; then
	chk "19f. a value that cannot be an interface name is refused" "printed" "refused"
else
	echo "  ok   19f. a value that cannot be an interface name is refused"
fi
chk "19g. and prints nothing" "$(hysteria_status_one_json 'ev"il' 2>/dev/null)" ""

# --- 20. the MTU, IPv6 and the stored link MRU --------------------------------

# Setup records in the meta file what link MRU it started pppd with and what
# that means for IPv6. Each client stores the link MRU its session supports in
# a record of its own, which the next bring-up reads. The collector puts the
# two side by side. A figure or a state that is not on record is left out of
# the document: none is ever 0 or "ok" in its place.

# seed_mtu <1 for a bundle> <link MRU> <configured MRU, or nothing> [<meta line> ...]
seed_mtu() {
	local ml="$1" mru="$2" conf="$3" l
	shift 3
	reset
	DEVICE_MTU=""
	{
		echo "ifname=hy-wan"
		echo "multilink=$ml"
		echo "slots=3"
		echo "mtu=$mru"
		[ -z "$conf" ] || echo "mtu_configured=$conf"
		[ "$ml" != 1 ] || printf 'bundle_mtu=%s\nbundle=hysteria-wan\n' "$((mru - 6))"
		for l in "$@"; do
			echo "$l"
		done
	} > "$(hysteria_meta_file "$CFG")"
}

# record_raw <slot> <mtu> <for> <key> [<path>]: a client's stored record.
record_raw() {
	{
		printf 'mtu=%s\nfor=%s\nkey=%s\n' "$2" "$3" "$4"
		[ -z "$5" ] || printf 'path=%s\n' "$5"
	} > "$(hysteria_slot_mtu "$CFG" "$1")"
}

# record <slot> <mtu> <for> [<path>]: the same, with the key of the slot's YAML.
record() {
	record_raw "$1" "$2" "$3" \
		"$(hysteria_mtu_key "$(hysteria_slot_yaml "$CFG" "$1")")" "$4"
}

# An interface-level number or string, and whether the key is there at all.
tnum() {
	printf '%s' "${1%%'"links":'*}" | sed -n "s/.*\"$2\":\\([0-9]*\\).*/\\1/p"
}
tstr() {
	printf '%s' "${1%%'"links":'*}" | sed -n "s/.*\"$2\":\"\\([^\"]*\\)\".*/\\1/p"
}
carries() {
	case "${1%%'"links":'*}" in
	*"\"$2\":"*) echo yes ;;
	*) echo no ;;
	esac
}

# A meta file with none of the MTU and IPv6 lines: each field that has no line
# is not known and is left out.
reset
DEVICE_MTU=""
doc=$(status_json "$CFG")
chk "20a. with no IPv6 line on record there is no ipv6 field" "$(carries "$doc" ipv6)" "no"
chk "20b. and no cause" "$(carries "$doc" ipv6_cause)" "no"
chk "20c. the link MRU is the one on record" "$(tnum "$doc" link_mru)" "1399"
chk "20d. and mtu is still the interface MTU" "$(tnum "$doc" mtu)" "1393"
chk "20e. with no configured MRU on record nothing is pending" \
	"$(carries "$doc" mtu_pending)" "no"
chk "20f. no slot is named" "$(carries "$doc" mtu_slot)" "no"
chk "20g. and a device MTU that cannot be read is left out" \
	"$(carries "$doc" device_mtu)" "no"

# Large enough.
seed_mtu 1 1390 1390 ipv6_mtu=ok ipv6_need=1286
doc=$(status_json "$CFG")
chk "20h. large enough is ok" "$(tstr "$doc" ipv6)" "ok"
chk "20i. with no cause" "$(carries "$doc" ipv6_cause)" "no"
chk "20j. and no need" "$(carries "$doc" ipv6_need)" "no"
chk "20k. the interface MTU of a bundle is the link MRU less six" "$(tnum "$doc" mtu)" "1384"
chk "20l. and the link MRU is beside it" "$(tnum "$doc" link_mru)" "1390"

# Too small, because of the figure one slot stored.
seed_mtu 1 1239 1390 mtu_slot=2 ipv6_mtu=too_small ipv6_need=1286
record 2 1239 1390
doc=$(status_json "$CFG")
chk "20m. too small is mtu_too_small" "$(tstr "$doc" ipv6)" "mtu_too_small"
chk "20n. the cause is the slot" "$(tstr "$doc" ipv6_cause)" "slot"
chk "20o. which is named" "$(tnum "$doc" mtu_slot)" "2"
chk "20p. with its server" "$(tstr "$doc" mtu_server)" "srv2.example.com:443"
chk "20q. the need is the link MRU a bundle needs" "$(tnum "$doc" ipv6_need)" "1286"
chk "20r. the link MRU is the stored one, not a raised one" "$(tnum "$doc" link_mru)" "1239"
chk "20s. and the interface MTU follows it" "$(tnum "$doc" mtu)" "1233"
chk "20t. the record is what is in use, so nothing is pending" \
	"$(carries "$doc" mtu_pending)" "no"

# Too small as configured, on a single link.
seed_mtu 0 1270 1270 ipv6_mtu=too_small ipv6_need=1280
doc=$(status_json "$CFG")
chk "20u. a configured MRU below the need is mtu_too_small" "$(tstr "$doc" ipv6)" "mtu_too_small"
chk "20v. the cause is the configuration" "$(tstr "$doc" ipv6_cause)" "configured"
chk "20w. the need is the link MRU a single link needs" "$(tnum "$doc" ipv6_need)" "1280"
chk "20x. no slot is named" "$(carries "$doc" mtu_slot)" "no"
chk "20y. and no server" "$(carries "$doc" mtu_server)" "no"

# Turned off by the operator.
seed_mtu 0 1390 1390 ipv6_mtu=off ipv6_need=1280
doc=$(status_json "$CFG")
chk "20z. turned off by the operator is off" "$(tstr "$doc" ipv6)" "off"
chk "20aa. with no cause" "$(carries "$doc" ipv6_cause)" "no"
chk "20ab. and no need" "$(carries "$doc" ipv6_need)" "no"

# A value that is none of the three is not a state.
seed_mtu 1 1390 1390 ipv6_mtu=banana ipv6_need=1286
chk "20ac. a state this reader does not know is left out" \
	"$(carries "$(status_json "$CFG")" ipv6)" "no"
seed_mtu 1 1390 1390 ipv6_mtu=
chk "20ad. and so is an empty one" \
	"$(carries "$(status_json "$CFG")" ipv6)" "no"

# The far end lowered the device MTU after setup found the link MRU large
# enough. Found from the kernel's figure, for a bundle and for a single link.
seed_mtu 1 1390 1390 ipv6_mtu=ok ipv6_need=1286
DEVICE_MTU=1270
doc=$(status_json "$CFG")
chk "20ae. a device MTU below 1280 on a bundle is mtu_too_small" "$(tstr "$doc" ipv6)" "mtu_too_small"
chk "20af. the cause is the peer" "$(tstr "$doc" ipv6_cause)" "peer"
chk "20ag. the device MTU is given" "$(tnum "$doc" device_mtu)" "1270"
chk "20ah. and no link MRU is asked for, because it is large enough" \
	"$(carries "$doc" ipv6_need)" "no"
chk "20ai. mtu is still what setup asked for" "$(tnum "$doc" mtu)" "1384"

seed_mtu 0 1390 1390 ipv6_mtu=ok ipv6_need=1280
DEVICE_MTU=1279
doc=$(status_json "$CFG")
chk "20aj. 1279 on a single link is the peer too" "$(tstr "$doc" ipv6_cause)" "peer"
DEVICE_MTU=1280
doc=$(status_json "$CFG")
chk "20ak. 1280 is ok" "$(tstr "$doc" ipv6)" "ok"
chk "20al. and the device MTU is given all the same" "$(tnum "$doc" device_mtu)" "1280"

# With no device there is no device MTU to compare.
DEVICE_MTU=1270
DEVICE_UP=0
doc=$(status_json "$CFG")
chk "20am. a device that is not there lowers nothing" "$(tstr "$doc" ipv6)" "ok"
chk "20an. and has no device MTU" "$(carries "$doc" device_mtu)" "no"
DEVICE_UP=1

# The peer case is only for a state that setup found ok.
seed_mtu 0 1390 1390 ipv6_mtu=off ipv6_need=1280
DEVICE_MTU=1270
chk "20ao. off stays off under a low device MTU" \
	"$(tstr "$(status_json "$CFG")" ipv6)" "off"
seed_mtu 0 1270 1270 ipv6_mtu=too_small ipv6_need=1280
DEVICE_MTU=1200
chk "20ap. and a configured cause stays configured" \
	"$(tstr "$(status_json "$CFG")" ipv6_cause)" "configured"
DEVICE_MTU=""

# A figure stored after setup, which pppd cannot take in this session.
seed_mtu 1 1390 1390 ipv6_mtu=ok ipv6_need=1286
record 2 1239 1390
doc=$(status_json "$CFG")
chk "20aq. a narrower record on a bundle is pending, as an interface MTU" \
	"$(tnum "$doc" mtu_pending)" "1233"
chk "20ar. and mtu is still the one in use" "$(tnum "$doc" mtu)" "1384"
chk "20as. the IPv6 state is still the one setup found" "$(tstr "$doc" ipv6)" "ok"

seed_mtu 1 1390 1390
record 1 1300 1390
record 3 1250 1390
chk "20at. the narrowest record is the pending one" \
	"$(tnum "$(status_json "$CFG")" mtu_pending)" "1244"

seed_mtu 0 1390 1390
record 1 1286 1390 1239
chk "20au. on a single link the pending MTU is the stored link MRU" \
	"$(tnum "$(status_json "$CFG")" mtu_pending)" "1286"

seed_mtu 1 1390 1390
record 1 1390 1390
chk "20av. a record equal to the link MRU in use is not pending" \
	"$(carries "$(status_json "$CFG")" mtu_pending)" "no"

seed_mtu 1 1390 1390
chk "20aw. no record at all is not pending" \
	"$(carries "$(status_json "$CFG")" mtu_pending)" "no"

seed_mtu 1 1390 1390
record_raw 2 1239 1390 0123456789abcdef
chk "20ax. a record with another key is not pending" \
	"$(carries "$(status_json "$CFG")" mtu_pending)" "no"

seed_mtu 1 1390 1390
record 2 1239 1300
chk "20ay. nor one measured against another MRU" \
	"$(carries "$(status_json "$CFG")" mtu_pending)" "no"

seed_mtu 1 1390 ""
record 2 1239 1390
chk "20az. with no configured MRU on record the answer is not known" \
	"$(carries "$(status_json "$CFG")" mtu_pending)" "no"

# The path became wider: the record is the configured MRU again.
seed_mtu 1 1239 1390 mtu_slot=2 ipv6_mtu=too_small ipv6_need=1286
record 2 1390 1390
doc=$(status_json "$CFG")
chk "20ba. a wider record is pending too" "$(tnum "$doc" mtu_pending)" "1384"
chk "20bb. and IPv6 is as setup left it until the next bring-up" \
	"$(tstr "$doc" ipv6)" "mtu_too_small"

# The record that gave the link MRU is gone: the next bring-up has the
# configured MRU.
seed_mtu 1 1239 1390 mtu_slot=2 ipv6_mtu=too_small ipv6_need=1286
chk "20bc. with the record gone the configured MRU is pending" \
	"$(tnum "$(status_json "$CFG")" mtu_pending)" "1384"

# The path figure of a link whose session is up.
seed_mtu 1 1390 1390
seed_carrying 1 holder
record 1 1286 1390 1239
record 2 1286 1390 1250
doc=$(status_json "$CFG")
chk "20bd. a link that is up shows the path figure of its record" \
	"$(link_field "$doc" 1 path_mru)" "1239"
chk "20be. a link that is not up shows none" "$(link_field "$doc" 2 path_mru)" ""
chk "20bf. the figure for pppd is not shown as the link's mtu" \
	"$(link_field "$doc" 1 mtu)" ""

seed_mtu 1 1390 1390
seed_carrying 1 holder
record 1 1390 1390
chk "20bg. a record with no path line gives no path figure" \
	"$(link_field "$(status_json "$CFG")" 1 path_mru)" ""

seed_mtu 1 1390 1390
seed_carrying 1 holder
record_raw 1 1286 1390 0123456789abcdef 1239
chk "20bh. a record with another key gives none" \
	"$(link_field "$(status_json "$CFG")" 1 path_mru)" ""

seed_mtu 1 1390 1390
seed_carrying 1 holder
seed_carrying 3
record 1 1286 1390 1239
record 3 1300 1390 1260
doc=$(status_json "$CFG")
chk "20bi. each link has its own path figure" \
	"$(link_field "$doc" 1 path_mru),$(link_field "$doc" 3 path_mru)" "1239,1260"

# A single server: no pool, and the client's own state says the session is up.
seed_mtu 0 1390 1390
echo "state=up" > "$(hysteria_slot_client "$CFG" 1)"
record 1 1286 1390 1239
chk "20bj. a single link that is up shows its path figure" \
	"$(link_field "$(status_json "$CFG")" 1 path_mru)" "1239"

# An interface whose client configuration is the operator's own file.
seed_mtu 0 1390 1390 "config_file=$BASE/own.yaml"
echo "server: '192.0.2.9:443'" > "$BASE/own.yaml"
record_raw 1 1300 1390 "$(hysteria_mtu_key "$BASE/own.yaml")"
chk "20bk. the key of the operator's file is the one that counts" \
	"$(tnum "$(status_json "$CFG")" mtu_pending)" "1300"

# A reader that cannot read the client configuration of a slot cannot work out
# the stored link MRU. The record of slot 2 is the one in use, so a reader that
# took the configured figure as the answer would say that 1384 is pending.
seed_mtu 1 1239 1390 mtu_slot=2
record 2 1239 1390
rm -f "$(hysteria_slot_yaml "$CFG" 3)"
chk "20bl. with a client configuration that cannot be read nothing is pending" \
	"$(carries "$(status_json "$CFG")" mtu_pending)" "no"

# --- 21. the route pin setting ------------------------------------------------

# tbool <document> <key>: true, false, or absent when the key is not there.
tbool() {
	case "${1%%'"links":'*}" in
	*"\"$2\":true"*) echo true ;;
	*"\"$2\":false"*) echo false ;;
	*) echo absent ;;
	esac
}

seed_mtu 1 1390 1390 route_pin=1
chk "21a. route_pin=1 in the meta file is true" \
	"$(tbool "$(status_json "$CFG")" route_pin)" "true"
seed_mtu 1 1390 1390 route_pin=0
chk "21b. route_pin=0 is false" \
	"$(tbool "$(status_json "$CFG")" route_pin)" "false"
seed_mtu 1 1390 1390
chk "21c. no line leaves the field out" \
	"$(tbool "$(status_json "$CFG")" route_pin)" "absent"
seed_mtu 1 1390 1390 route_pin=yes
chk "21d. and so does a value that is not 1 or 0" \
	"$(tbool "$(status_json "$CFG")" route_pin)" "absent"
seed_mtu 1 1390 1390 route_pin=0
chk "21e. the field is in the part of the document before the links" \
	"$(carries "$(status_json "$CFG")" route_pin)" "yes"

# --- 22. a time that is not known ---------------------------------------------

# The uptime figures come out of files. One that is not a number gives no
# figure: the field is left out and is never 0.
seed_mtu 1 1390 1390
ln -sfn "$$" "$(hysteria_claims_dir "$CFG")/1"
{
	echo "pid=$$"
	echo "role=member"
	echo "state=running"
	echo "since=soon"
	echo "joined=1"
} > "$(hysteria_slot_state "$CFG" 1)"
echo "state=up" > "$(hysteria_slot_client "$CFG" 1)"
{
	echo "code=LNS_UNREACHABLE"
	echo "at=later"
} > "$(hysteria_slot_lasterr "$CFG" 2)"
doc=$(status_json "$CFG")
links=${doc#*'"links":['}
chk "22a. a start time that is not a number gives no duration" \
	"$(printf '%s' "$links" | sed -n 's/.*"for":.*/found/p')" ""
chk "22b. an error time that is not a number gives no age" \
	"$(printf '%s' "$links" | sed -n 's/.*"ago":.*/found/p')" ""
chk "22c. and the error is still reported" \
	"$(printf '%s' "$links" | sed -n 's/.*"code":"LNS_UNREACHABLE".*/found/p')" "found"

# --- 23. a router whose present time cannot be read ---------------------------

# hysteria_uptime fails when the uptime of the router cannot be read. Each
# duration of the document is then not known: its field is left out and is
# never 0, and the rest of the document is what it is with a time.
reset
DEVICE_STATS=0
DEVICE_MTU=""
seed_carrying 1 holder
{
	echo "code=LNS_UNREACHABLE"
	echo "at=$((NOW - 120))"
} > "$(hysteria_slot_lasterr "$CFG" 2)"
seed_hold "$CFG" wan $((NOW - 600)) $((NOW - 60))
timed=$(status_json "$CFG")
hysteria_uptime() { return 1; }
doc=$(status_json "$CFG")
hysteria_uptime() { echo "$NOW"; }
chk "23a. with no present time the document has no duration and no age" "$doc" \
	"{\"interface\":\"wan\",\"device\":\"hy-wan\",\"up\":true,\"state\":\"up\",\"multilink\":true,\"bundle_state\":\"formed\",\"bundle\":\"hysteria-wan\",\"mtu\":1393,\"link_mru\":1399,\"links_configured\":3,\"links_up\":1,\"servers_ignored\":0,\"supervisors_spare\":0,\"gate\":{\"held\":true,\"follows\":\"uplink\",\"uplink\":\"wan\"},\"links\":[{\"slot\":1,\"server\":\"srv1.example.com:443\",\"role\":\"holder\",\"state\":\"carrying\",\"pid\":$$,\"joined\":true,\"joined_by\":\"bundle-created\"},{\"slot\":2,\"server\":\"srv2.example.com:443\",\"state\":\"retrying\",\"last_error\":{\"code\":\"LNS_UNREACHABLE\"}},{\"slot\":3,\"server\":\"srv3.example.com:443\",\"state\":\"idle\"}]}"
chk "23b. the same files with a present time have the three figures" \
	"$(printf '%s' "$timed" | tr ',' '\n' | grep -c -e '^"for":600$' -e '^"ago":120}}$' -e '^"for":60}$')" "3"
chk "23c. and the two documents differ in those figures only" \
	"$(printf '%s' "$timed" | sed -e 's/,"for":[0-9]*//g' -e 's/,"ago":[0-9]*//g')" "$doc"

# The same for an interface that waits on the dial gate and has no meta file.
reset
rm -f "$(hysteria_meta_file "$CFG")"
seed_wait "$CFG" "$HANDLER" wan portal $((NOW - 30))
seed_handler "$HANDLER" "$CFG"
hysteria_uptime() { return 1; }
doc=$(status_one_json "$CFG")
hysteria_uptime() { echo "$NOW"; }
chk "23d. a wait with no present time has no duration" "$doc" \
	"{\"interface\":\"$CFG\",\"up\":false,\"state\":\"waiting\",\"gate\":{\"held\":false,\"follows\":\"uplink\",\"uplink\":\"wan\",\"verdict\":\"portal\"}}"

# A failure that is recorded while the time cannot be read has no time, and
# the reader gives it no age.
reset
hysteria_uptime() { return 1; }
hysteria_lasterr_write "$CFG" 2 "LINK_DOWN" ""
hysteria_uptime() { echo "$NOW"; }
chk "23e. a failure recorded with no present time has an empty time, not a zero" \
	"$(sed -n 's/^at=/at:/p' "$(hysteria_slot_lasterr "$CFG" 2)")" "at:"
doc=$(status_json "$CFG")
links=${doc#*'"links":['}
chk "23f. and the document reports it with no age" \
	"$(printf '%s' "$links" | sed -n 's/.*"last_error":{"code":"LINK_DOWN"}.*/found/p')" "found"

# A slot discovered via DNS carries its origin domain in the status JSON.
reset
echo "# origin: pool.example.net" >> "$(hysteria_slot_yaml "$CFG" 1)"
doc=$(status_json "$CFG")
chk "23g. DNS-discovered slot includes origin in link status JSON" \
	"$(printf '%s' "$doc" | sed -n 's/.*"slot":1,"server":"srv1.example.com:443","origin":"\([^"]*\)".*/\1/p')" \
	"pool.example.net"

# A DNS SD rotation pool capped by max_links reports links_configured=max_links
# and links_pool=slots while exposing every slot in links[].
reset
{
	echo "ifname=hy-$CFG"
	echo "multilink=1"
	echo "slots=4"
	echo "max_links=2"
	echo "mtu=1399"
	echo "bundle_mtu=1393"
	echo "bundle=hysteria-$CFG"
} > "$(hysteria_meta_file "$CFG")"
printf "server: 'srv4.example.com:443'\n" > "$(hysteria_slot_yaml "$CFG" 4)"
seed_carrying 1 holder
seed_carrying 2 member
doc=$(status_json "$CFG")
chk "23h. capped DNS SD pool reports links_configured=2, links_pool=4, links_up=2" \
	"$(top "$doc" links_configured)|$(top "$doc" links_pool)|$(top "$doc" links_up)" \
	"2|4|2"

# --- 24. every document is valid JSON -----------------------------------------

# Each document that a case above read through status_json, status_one_json or
# status_all_json went to the validity check. That covers the combinations of
# optional fields that no case compares whole.
json_report 24

exit $fail
