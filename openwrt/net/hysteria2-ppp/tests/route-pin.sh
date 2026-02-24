#!/bin/sh
# Exercises the server route pin's shell side: the ledger sweep in
# files/hysteria-ppp-common and the "pin" field in files/hysteria-ppp-statuslib.
#
#   sh openwrt/net/hysteria2-ppp/tests/route-pin.sh
#
# Runs anywhere with a POSIX shell, and like the other suites it is worth running
# under more than one -- the sweep reads its input with the shell's own field
# splitting and BusyBox ash is stricter than bash about several of the forms:
#
#   for sh in dash bash busybox\ sh; do $sh tests/route-pin.sh; done
#
# Nothing here touches the routing table. hysteria_pin_unpin is the one place the
# package deletes a route from a shell and it exists as a function precisely so
# that this suite can replace it with something that writes a line to a file -- a
# test that issued "ip route del" would be a test that breaks the machine running
# it. Sections 13 and 14 run the shipped hysteria_pin_unpin itself, and there
# "ip" is a shell function that records its arguments, which a shell finds
# before any program of that name.
#
# Three of these are the ones that cost an outage rather than a wrong status line:
#
#   Test 2  a pin whose owner is still alive is never removed. A link that fails
#           releases its server at once and the spare supervisor dials it soon
#           after, so by the time the supervisor that failed reaches its cleanup
#           the next generation may already have pinned the same address. Without
#           the pid on the line, the post-mortem deletes the live pin.
#   Test 3  a slot whose claim is held by a living process is skipped whatever its
#           ledger says. A client that has just started has not written its line
#           yet, and what is in the file in the meantime is its predecessor's.
#   Test 6  a line that is not what the client writes is neither acted on nor
#           carried forward. Everything on it reaches an "ip route del" argument
#           list, and the file is on a world-readable tmpfs.

SELF_DIR=$(dirname "$0")
FILES="$SELF_DIR/../files"

BASE=$(mktemp -d) || exit 1
trap 'rm -rf "$BASE"' EXIT

# The ledger path and the glob the sweep finds it with both hang off this one
# variable, which is exactly how the shipped code reads it. It is never set in
# production.
HYSTERIA_TEST_RUN_DIR="$BASE"
export HYSTERIA_TEST_RUN_DIR

# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-common"
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-statuslib"

# The pool, so that a claim can be seeded without reaching into /var/run.
hysteria_claims_dir() { echo "$BASE/hysteria-$1.claims"; }
hysteria_rotor_file() { echo "$BASE/hysteria-$1.rotor"; }
hysteria_meta_file()  { echo "$BASE/hysteria-$1.meta"; }
hysteria_gate_file()  { echo "$BASE/hysteria-$1.bundle"; }
hysteria_sup_pid()    { echo "$BASE/hysteria-$1-sup$2.pid"; }
hysteria_slot_yaml()  { echo "$BASE/hysteria-$1-$2.yaml"; }
hysteria_slot_state() { echo "$BASE/hysteria-$1-$2.state"; }
hysteria_slot_client() { echo "$BASE/hysteria-$1-$2.client"; }
hysteria_slot_lasterr() { echo "$BASE/hysteria-$1-$2.lasterr"; }
hysteria_slot_bytes() { echo "$BASE/hysteria-$1-$2.bytes"; }
hysteria_status_run_dir() { echo "$BASE"; }

NOW=100000
hysteria_uptime() { echo "$NOW"; }

DEVICE_UP=1
hysteria_status_device_up() { [ "$DEVICE_UP" = 1 ]; }
hysteria_status_device_stat() { return 1; }

# No syslog, and nothing to learn from one.
hysteria_pin_log() { :; }

# The seam. Every deletion the sweep decides on is recorded here instead of being
# carried out, so what a test asserts is the decision rather than the kernel's
# reaction to it.
UNPIN_LOG="$BASE/unpin"
UNPIN_FAIL=0
hysteria_pin_unpin() {
	echo "$1 ${2:--} $3" >> "$UNPIN_LOG"
	[ "$UNPIN_FAIL" = 1 ] && return 1
	return 0
}

CFG=wan
DEAD=999991
fail=0

chk() {
	if [ "$2" = "$3" ]; then
		echo "  ok   $1"
	else
		echo "  FAIL $1: got '$2' want '$3'"
		fail=1
	fi
}

reset() {
	rm -rf "$BASE"
	mkdir -p "$BASE" "$(hysteria_claims_dir "$CFG")"
	: > "$UNPIN_LOG"
	UNPIN_FAIL=0
	DEVICE_UP=1
	{
		echo "ifname=hy-wan"
		echo "multilink=1"
		echo "slots=2"
		echo "mtu=1390"
		echo "bundle_mtu=1384"
	} > "$(hysteria_meta_file "$CFG")"
	: > "$(hysteria_gate_file "$CFG")"
	echo "server: 'srv1.example.com:443'" > "$(hysteria_slot_yaml "$CFG" 1)"
	echo "server: 'srv2.example.com:443'" > "$(hysteria_slot_yaml "$CFG" 2)"
}

# One ledger line, as the Go client writes it.
seed_pin() {
	printf '%s %s %s %s\n' "$2" "$3" "${4:--}" "${5:-eth0}" \
		>> "$(hysteria_slot_pins "$CFG" "$1")"
}

unpins() { tr -d '\n' < "$UNPIN_LOG"; }

ledger() {
	if [ -f "$(hysteria_slot_pins "$CFG" "$1")" ]; then
		tr '\n' ';' < "$(hysteria_slot_pins "$CFG" "$1")"
	else
		printf 'gone'
	fi
}

link_field() {
	printf '%s' "$1" | sed -n "s/.*\"slot\":$2,\\(.*\\)/\\1/p" |
		sed -n "s/.*\"$3\":\"\\([^\"]*\\)\".*/\\1/p"
}

# --- 1. a pin whose owner is gone is removed ---------------------------------

# The ordinary case, and the one the whole feature depends on: a client killed
# with its pppd never removes its own route, and nothing else on the router knows
# the route exists except this file.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
hysteria_pins_sweep "$CFG"
chk "1a. a dead owner's route is deleted" "$(unpins)" "203.0.113.7/32 192.0.2.1 eth0"
chk "1b. and its ledger goes with it" "$(ledger 1)" "gone"

# --- 2. a pin whose owner is alive is left completely alone ------------------

# This shell is a pid that is certainly running, which is the next generation of
# the link as far as the sweep can tell. Deleting its route because a previous
# generation's supervisor happened to be cleaning up is the failure the pid on
# each line exists to prevent.
reset
seed_pin 1 "$$" 203.0.113.7/32 192.0.2.1 eth0
hysteria_pins_sweep "$CFG"
chk "2a. a live owner's route is not deleted" "$(unpins)" ""
chk "2b. and its ledger line survives" "$(ledger 1)" "$$ 203.0.113.7/32 192.0.2.1 eth0;"

# A dead line beside a live one: one goes, one stays, and the file is rewritten
# rather than removed.
reset
seed_pin 1 "$$" 203.0.113.7/32 192.0.2.1 eth0
seed_pin 1 "$DEAD" 198.51.100.9/32 192.0.2.1 eth0
hysteria_pins_sweep "$CFG"
chk "2c. only the dead owner's route is deleted" "$(unpins)" "198.51.100.9/32 192.0.2.1 eth0"
chk "2d. and only its line is dropped" "$(ledger 1)" "$$ 203.0.113.7/32 192.0.2.1 eth0;"

# --- 3. a slot claimed by a living process is skipped entirely ---------------

# The window the claim closes: a client that has just taken this slot has not
# written its line yet, so what a sweep finds is the record of the generation
# before it -- with a dead pid on it, and describing a route the new client may
# have just re-installed. Nothing in the file can tell those apart; the claim can.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
ln -s "$$" "$(hysteria_claims_dir "$CFG")/1"
hysteria_pins_sweep "$CFG"
chk "3a. a live claim stops the sweep touching the slot" "$(unpins)" ""
chk "3b. and the ledger is left as it was" "$(ledger 1)" "$DEAD 203.0.113.7/32 192.0.2.1 eth0;"

# A claim whose owner is gone is no protection at all -- that is the residue of
# the generation that died, which is exactly what is being swept.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
ln -s "$DEAD" "$(hysteria_claims_dir "$CFG")/1"
hysteria_pins_sweep "$CFG"
chk "3c. a dead claim does not protect the pin" "$(unpins)" "203.0.113.7/32 192.0.2.1 eth0"

# --- 4. sweeping one slot leaves the others alone ----------------------------

# What a supervisor cleaning up after its own link asks for. Sweeping the whole
# interface from there would delete the pins of links that are still running.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
seed_pin 2 "$DEAD" 198.51.100.9/32 192.0.2.1 eth0
hysteria_pins_sweep "$CFG" 2
chk "4a. only the named slot is swept" "$(unpins)" "198.51.100.9/32 192.0.2.1 eth0"
chk "4b. the other slot's ledger is untouched" "$(ledger 1)" "$DEAD 203.0.113.7/32 192.0.2.1 eth0;"

# And with no slot named, both go. This is teardown.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
seed_pin 2 "$DEAD" 198.51.100.9/32 192.0.2.1 eth0
hysteria_pins_sweep "$CFG"
chk "4c. with no slot named every slot is swept" \
	"$(sort "$UNPIN_LOG" | tr '\n' ';')" \
	"198.51.100.9/32 192.0.2.1 eth0;203.0.113.7/32 192.0.2.1 eth0;"

# --- 5. another interface's ledger is never touched --------------------------

# The glob is per interface, and it has to be: an ifdown of one hysteria
# interface must not unpin the servers of another that is carrying traffic.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
printf '%s 198.51.100.9/32 192.0.2.1 eth0\n' "$DEAD" > "$BASE/hysteria-wan2-1.pins"
hysteria_pins_sweep "$CFG"
chk "5a. only this interface's pins are swept" "$(unpins)" "203.0.113.7/32 192.0.2.1 eth0"
chk "5b. the other interface's ledger is intact" \
	"$(tr '\n' ';' < "$BASE/hysteria-wan2-1.pins")" \
	"$DEAD 198.51.100.9/32 192.0.2.1 eth0;"

# --- 6. a line the client did not write is refused ---------------------------

# /var/run is a world-readable tmpfs and every field here reaches an
# "ip route del" argument list. A line that is not exactly the four fields the
# client writes is neither acted on nor carried forward -- it names no route this
# package installed, so there is nothing to preserve.
reset
{
	echo "notapid 203.0.113.7/32 192.0.2.1 eth0"
	echo "$DEAD 203.0.113.7/32 192.0.2.1 eth0; rm -rf /"
	echo "$DEAD"
} > "$(hysteria_slot_pins "$CFG" 1)"
hysteria_pins_sweep "$CFG"
chk "6a. nothing is deleted from a malformed ledger" "$(unpins)" ""
chk "6b. and the file is emptied rather than kept" "$(ledger 1)" "gone"

# --- 7. a deletion that fails still drops the line ---------------------------

# The owner is gone, so nothing will ever come back for this line. Keeping it
# would mean retrying the same failing deletion at every teardown for the life of
# the router; the warning names the route, which is what somebody needs in order
# to remove it by hand.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
UNPIN_FAIL=1
hysteria_pins_sweep "$CFG"
chk "7a. a failed deletion is still attempted" "$(unpins)" "203.0.113.7/32 192.0.2.1 eth0"
chk "7b. and the line is not left to be retried forever" "$(ledger 1)" "gone"

# --- 8. a directly connected parent leaves no gateway ------------------------

# A WAN that reaches the server on-link gives a pin with no next hop. The dash is
# how that is written down, so that every line still has four fields and one
# "read -r" reads it.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 - eth0
hysteria_pins_sweep "$CFG"
chk "8. a pin with no gateway is removed as one" "$(unpins)" "203.0.113.7/32 - eth0"

# --- 9. the collector reports a live pin and not a dead one ------------------

reset
ln -sfn "$$" "$(hysteria_claims_dir "$CFG")/1"
{
	echo "pid=$$"
	echo "role=member"
	echo "state=running"
	echo "since=$((NOW - 600))"
	echo "joined=1"
} > "$(hysteria_slot_state "$CFG" 1)"
echo "state=up" > "$(hysteria_slot_client "$CFG" 1)"
seed_pin 1 "$$" 203.0.113.7/32 192.0.2.1 eth0
doc=$(hysteria_status_json "$CFG")
chk "9a. a live pin is reported" "$(link_field "$doc" 1 dst)" "203.0.113.7/32"
chk "9b. with its next hop" "$(link_field "$doc" 1 via)" "192.0.2.1"
chk "9c. and its device" "$(link_field "$doc" 1 dev)" "eth0"

# A ledger left by a client that was killed describes a route the sweep has not
# reached yet. Reported beside a link that is down it would read as "this link is
# pinned", which is the opposite of the truth.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
doc=$(hysteria_status_json "$CFG")
chk "9d. a pin whose owner is gone is not reported" "$(link_field "$doc" 1 dst)" ""

# And a slot with no ledger at all says nothing rather than an empty field, which
# a reader would have to distinguish from a pin to the empty string.
reset
doc=$(hysteria_status_json "$CFG")
chk "9e. a slot with no pin emits no field" \
	"$(printf '%s' "$doc" | sed -n 's/.*"pin".*/found/p')" ""

# The document still has to parse. The pin is a nested object beside last_error,
# and an unbalanced brace there blanks every interface on the page rather than
# one field.
reset
ln -sfn "$$" "$(hysteria_claims_dir "$CFG")/1"
{
	echo "pid=$$"
	echo "role=member"
	echo "state=running"
	echo "since=$((NOW - 600))"
	echo "joined=1"
} > "$(hysteria_slot_state "$CFG" 1)"
echo "state=up" > "$(hysteria_slot_client "$CFG" 1)"
seed_pin 1 "$$" 2001:db8::1/128 - eth0
doc=$(hysteria_status_json "$CFG")
chk "9f. an IPv6 pin with no gateway is reported" "$(link_field "$doc" 1 dst)" "2001:db8::1/128"
chk "9g. and no via is emitted for it" \
	"$(printf '%s' "$doc" | sed -n 's/.*"via".*/found/p')" ""
chk "9h. braces balance" \
	"$(printf '%s' "$doc" | tr -cd '{' | wc -c | tr -d ' ')" \
	"$(printf '%s' "$doc" | tr -cd '}' | wc -c | tr -d ' ')"

# --- 10. a swept ledger keeps the mode the client created it with ------------
#
# The Go writer creates this file 0600. The sweep rewrites it through a temporary
# and a rename, which means the mode comes from the sweeping process's umask
# unless something sets it -- and a root shell's umask is usually 022. That would
# publish every server address this router dials to any local user, silently, and
# only on the sweep path, so a router would start out correct and widen the file
# the first time a link died.
#
# Seeded deliberately wide so that the assertion is about what the sweep does
# rather than about what the seed happened to leave behind.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
seed_pin 1 "$$" 198.51.100.9/32 192.0.2.1 eth0
chmod 644 "$(hysteria_slot_pins "$CFG" 1)"
hysteria_pins_sweep "$CFG"
chk "10a. the rewritten ledger is 0600" \
	"$(ls -l "$(hysteria_slot_pins "$CFG" 1)" 2>/dev/null | cut -c1-10)" "-rw-------"
chk "10b. and it kept the live owner's line" "$(ledger 1)" "$$ 198.51.100.9/32 192.0.2.1 eth0;"

# --- 11. a route two links pinned outlives the first of them -----------------

# Two clients can legitimately dial one address, and none of the three ways needs
# anything to be misconfigured: the same host listed twice gives two slots the
# same server, two interfaces can point at one concentrator, and two names can
# resolve to one address, which is what a round-robin A record does by design.
# The first client installs the route and the second replaces it -- both ledgers
# name it and both are right to.
#
# Deleting it when the first of them dies takes the route from the survivor,
# which still uses it. The survivor checks its pin every 5 seconds during a live
# session and puts the route back at its next check, and until then its own
# packets to its own server can go into the tunnel it is carrying.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
seed_pin 2 "$$" 203.0.113.7/32 192.0.2.1 eth0
hysteria_pins_sweep "$CFG"
chk "11a. a route another live link still pins is not deleted" "$(unpins)" ""
chk "11b. the dead owner's line is still dropped" "$(ledger 1)" "gone"
chk "11c. and the live owner's line is what keeps it accounted for" \
	"$(ledger 2)" "$$ 203.0.113.7/32 192.0.2.1 eth0;"

# The same across interfaces, which is the case a per-interface glob cannot see:
# two bundles pointed at one concentrator share nothing but the address.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
printf '%s 203.0.113.7/32 192.0.2.1 eth0\n' "$$" > "$BASE/hysteria-wan2-1.pins"
hysteria_pins_sweep "$CFG"
chk "11d. another interface's live claim counts too" "$(unpins)" ""
chk "11e. and its ledger is still never rewritten" \
	"$(tr '\n' ';' < "$BASE/hysteria-wan2-1.pins")" \
	"$$ 203.0.113.7/32 192.0.2.1 eth0;"

# And when the last claim on it is dead the route goes, which is what makes the
# check above a check rather than a refusal to tidy up. A route no live process
# claims is the stale next hop this whole sweep exists to collect.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
printf '%s 203.0.113.7/32 192.0.2.1 eth0\n' "$DEAD" > "$BASE/hysteria-wan2-1.pins"
hysteria_pins_sweep "$CFG"
chk "11f. a dead claim elsewhere does not protect the route" \
	"$(unpins)" "203.0.113.7/32 192.0.2.1 eth0"

# A live claim on a different address is not a claim on this one. The comparison
# is the destination and nothing else.
reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
seed_pin 2 "$$" 198.51.100.9/32 192.0.2.1 eth0
hysteria_pins_sweep "$CFG"
chk "11g. a live claim on another address protects nothing" \
	"$(unpins)" "203.0.113.7/32 192.0.2.1 eth0"

# --- 12. a ledger nothing was dropped from is left as it stands --------------

# The client and the sweep share no lock. The client renames a new ledger into
# place at each of its own writes, so a sweep that wrote back a file it had
# dropped nothing from could put back a line the owner removed a moment before.
#
# Seeded wide, as in section 10, so that a rewrite would show: the sweep sets
# 0600 on every file it writes.
reset
seed_pin 1 "$$" 203.0.113.7/32 192.0.2.1 eth0
seed_pin 1 "$$" 198.51.100.9/32 192.0.2.1 eth0
chmod 644 "$(hysteria_slot_pins "$CFG" 1)"
hysteria_pins_sweep "$CFG"
chk "12a. a ledger of live owners is not written again" \
	"$(ls -l "$(hysteria_slot_pins "$CFG" 1)" 2>/dev/null | cut -c1-10)" "-rw-r--r--"
chk "12b. and says what it said" "$(ledger 1)" \
	"$$ 203.0.113.7/32 192.0.2.1 eth0;$$ 198.51.100.9/32 192.0.2.1 eth0;"
chk "12c. and nothing is deleted" "$(unpins)" ""

# An empty ledger has no line to drop either.
reset
: > "$(hysteria_slot_pins "$CFG" 1)"
hysteria_pins_sweep "$CFG"
chk "12d. an empty ledger is left where it is" "$(ledger 1)" ""

# Dropping one line carries every live owner's line into the new file, in the
# order they stood.
reset
seed_pin 1 "$$" 203.0.113.7/32 192.0.2.1 eth0
seed_pin 1 "$DEAD" 192.0.2.77/32 192.0.2.1 eth0
seed_pin 1 "$$" 198.51.100.9/32 - eth1
hysteria_pins_sweep "$CFG"
chk "12e. live owners' lines are carried as they stood" "$(ledger 1)" \
	"$$ 203.0.113.7/32 192.0.2.1 eth0;$$ 198.51.100.9/32 - eth1;"

# --- 13. the deletion itself -------------------------------------------------

# From here on hysteria_pin_unpin is the shipped one, cut out of the file by name
# and defined over the stand-in above, and "ip" is the function below. What is
# asserted is every argument list that reaches ip: that is the whole of what the
# package asks of the routing table from a shell.
#
# The function answers as the ip of BusyBox does. A listing takes no account of
# "proto" and prints every route to the destination, also one without the tag
# (IP_UNTAGGED=1). A delete with the tag removes a tagged route (IP_TAGGED=1)
# and answers a destination with no tagged route with the kernel's "No such
# process" and status 2. IP_DEL_ERR is another answer of the kernel to a delete.
IP_LOG="$BASE/ip"
IP_TAGGED=1
IP_UNTAGGED=0
IP_DEL_ERR=""
ip() {
	echo "$*" >> "$IP_LOG"
	case "$3" in
	show)
		[ "$IP_TAGGED" = 1 ] && echo "$4 via 192.0.2.1 dev eth0"
		[ "$IP_UNTAGGED" = 1 ] && echo "$4 via 192.0.2.254 dev eth1"
		return 0
		;;
	del)
		if [ -n "$IP_DEL_ERR" ]; then
			echo "ip: RTNETLINK answers: $IP_DEL_ERR" >&2
			return 2
		fi
		[ "$IP_TAGGED" = 1 ] && return 0
		echo "ip: RTNETLINK answers: No such process" >&2
		return 2
		;;
	esac
	return 1
}
ip_calls() {
	[ -f "$IP_LOG" ] || return 0
	tr '\n' ';' < "$IP_LOG"
}
ip_reset() {
	reset
	IP_TAGGED=1
	IP_UNTAGGED=0
	IP_DEL_ERR=""
}

unpin_text=$(sed -n '/^hysteria_pin_unpin() {/,/^}/p' "$FILES/hysteria-ppp-common")
[ -n "$unpin_text" ] || {
	echo "  FAIL could not extract hysteria_pin_unpin from $FILES/hysteria-ppp-common" >&2
	exit 1
}
eval "$unpin_text"

# The route is deleted by its destination and the tag, in one command. The next
# hop and the device on the ledger line are what was true when the pin was
# installed, and they are not part of it.
ip_reset
hysteria_pin_unpin 203.0.113.7/32 192.0.2.1 eth0
chk "13a. a tagged route that exists is removed" "$?" "0"
chk "13b. by its destination and the tag alone" "$(ip_calls)" \
	"-4 route del 203.0.113.7/32 proto 158;"

ip_reset
hysteria_pin_unpin 2001:db8::1/128 - eth0
chk "13c. an IPv6 pin is removed in its own family" "$(ip_calls)" \
	"-6 route del 2001:db8::1/128 proto 158;"

# The ordinary case: the kernel dropped the route when its device went down.
ip_reset
IP_TAGGED=0
hysteria_pin_unpin 203.0.113.7/32 192.0.2.1 eth0
chk "13d. a pin that is already gone is success" "$?" "0"
chk "13e. and the tagged delete is the only command" "$(ip_calls)" \
	"-4 route del 203.0.113.7/32 proto 158;"

# The pin is gone and a host route without the tag goes to the same server. A
# listing names that route whatever "proto" it is given; the delete does not
# match it.
ip_reset
IP_TAGGED=0
IP_UNTAGGED=1
hysteria_pin_unpin 203.0.113.7/32 192.0.2.1 eth0
chk "13f. a route without the tag to the same server is not a pin left behind" "$?" "0"
chk "13g. and it is not asked about or deleted" "$(ip_calls)" \
	"-4 route del 203.0.113.7/32 proto 158;"

# A delete that is refused is reported, and is not tried again in a form that
# could match a route this package did not install.
ip_reset
IP_DEL_ERR="Operation not permitted"
if hysteria_pin_unpin 203.0.113.7/32 192.0.2.1 eth0; then
	chk "13h. a delete that is refused is a failure" "succeeded" "failed"
else
	echo "  ok   13h. a delete that is refused is a failure"
fi
chk "13i. and there is no second delete without the tag" "$(ip_calls)" \
	"-4 route del 203.0.113.7/32 proto 158;"

# --- 14. the sweep and the deletion together ---------------------------------

# What the sweep says, by level, so that a warning is something a test can see.
PIN_LOG="$BASE/pinlog"
hysteria_pin_log() { echo "$1" >> "$PIN_LOG"; }
pin_levels() {
	[ -f "$PIN_LOG" ] || return 0
	tr '\n' ';' < "$PIN_LOG"
}

# A dead owner whose route the kernel has already dropped. The line goes, and
# nobody is told that a route could not be removed.
ip_reset
IP_TAGGED=0
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
hysteria_pins_sweep "$CFG"
chk "14a. a dead owner's line is dropped when its route is already gone" \
	"$(ledger 1)" "gone"
chk "14b. with the tagged delete alone" "$(ip_calls)" "-4 route del 203.0.113.7/32 proto 158;"
chk "14c. and no warning" "$(pin_levels)" "notice;"

# The same with a host route of the operator to that server in the table.
rm -f "$PIN_LOG"
ip_reset
IP_TAGGED=0
IP_UNTAGGED=1
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
hysteria_pins_sweep "$CFG"
chk "14c2. a route without the tag to the same server gives no warning" \
	"$(pin_levels)" "notice;"

rm -f "$PIN_LOG"
ip_reset
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
seed_pin 1 "$$" 198.51.100.9/32 192.0.2.1 eth0
hysteria_pins_sweep "$CFG"
chk "14d. a dead owner's route that is still there is deleted by its tag" \
	"$(ip_calls)" \
	"-4 route del 203.0.113.7/32 proto 158;"
chk "14e. the live owner's line is carried" "$(ledger 1)" \
	"$$ 198.51.100.9/32 192.0.2.1 eth0;"
chk "14f. and its route is not asked about" \
	"$(ip_calls | sed -n 's/.*198\.51\.100\.9.*/asked/p')" ""

rm -f "$PIN_LOG"
ip_reset
IP_DEL_ERR="Operation not permitted"
seed_pin 1 "$DEAD" 203.0.113.7/32 192.0.2.1 eth0
hysteria_pins_sweep "$CFG"
chk "14g. a delete that is refused is a warning" "$(pin_levels)" "warn;"
chk "14h. and the line still goes" "$(ledger 1)" "gone"

exit $fail
