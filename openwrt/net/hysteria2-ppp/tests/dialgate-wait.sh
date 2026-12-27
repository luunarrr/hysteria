#!/bin/sh
# Exercises the wait the protocol handler blocks in before it dials:
# hysteria_connectivity_wait in files/hysteria.sh and hysteria_dialgate_wait in
# files/hysteria-ppp-dialgatelib behind it.
#
#   sh openwrt/net/hysteria2-ppp/tests/dialgate-wait.sh
#
# Runs anywhere with a POSIX shell, and like the other suites it is worth
# running under more than one:
#
#   for sh in dash bash busybox\ sh; do $sh tests/dialgate-wait.sh; done
#
# tests/dialgate.sh section 22 covers the ordinary wait: an uplink that is
# confirmed, one that is not, and a verdict arriving in the middle. This suite
# is about everything else that must end a wait, everything that must not, and
# the record a waiting handler keeps of itself:
#
#   Section 1  the record is written, refreshed and removed, on every way out
#              including a signal, and a reader can tell a live one from one
#              left behind. The reason given to netifd is sent without loss of
#              the interface configuration that the handler's shell holds.
#   Section 2  the configuration is read again while waiting: a gate turned
#              off, a gate aimed elsewhere, an interface made unnumbered and a
#              daemon removed all take effect without ifdown and ifup.
#   Section 3  the wait ends when no verdict can ever come -- a daemon that is
#              stopped, one that exits at every start, one that says it cannot
#              probe -- and at no other time: a plain "unknown" keeps waiting.
#   Section 4  connectivityd is asked for a fresh probe at the start and at
#              most once a minute.
#   Section 5  the handler asks the front end to put the sweeper back when a
#              hold is recorded.
#   Section 6  the handler's set-up function calls the wait, and calls it
#              before it stops the interface's supervisors.
#
# Time passes only when the wait asks for a tick, so nothing here races the
# clock except section 1's signal test, which has to block for real.

SELF_DIR=$(dirname "$0")
FILES="$SELF_DIR/../files"

BASE=$(mktemp -d) || exit 1
trap 'rm -rf "$BASE"' EXIT

# Every path the gate writes hangs off this one variable, exactly as the shipped
# code reads it. It is never set in production.
HYSTERIA_TEST_RUN_DIR="$BASE"
export HYSTERIA_TEST_RUN_DIR

# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-common"
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-statuslib"
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-dialgatelib"

# The shipped tick, kept before anything below replaces it: the signal test
# needs the real one, which blocks in "wait" on a background sleep.
sed -n '/^hysteria_dialgate_pause() {$/,/^}$/p' "$FILES/hysteria-ppp-dialgatelib" > "$BASE.pause"
trap 'rm -rf "$BASE" "$BASE.pause" "$BASE.wait"' EXIT

# The handler's own function, cut out of the shipped text by name: that file
# cannot be sourced here, because its first lines exit unless pppd and the
# client are installed.
sed -n '/^hysteria_connectivity_wait() {$/,/^}$/p' "$FILES/hysteria.sh" > "$BASE.wait"
# shellcheck disable=SC1090
. "$BASE.wait"

# --- what the wait reads from outside itself, driven rather than discovered ---

hysteria_status_run_dir() { echo "$BASE"; }

hysteria_dialgate_log() { printf '%s: %s\n' "$1" "$2" >> "$BASE/log"; }
log_count() {
	local n
	n=$(grep -c "$1" "$BASE/log" 2>/dev/null)
	case "$n" in
	"" | *[!0-9]*) n=0 ;;
	esac
	printf '%s' "$n"
}

NOW=30
hysteria_uptime() { echo "$NOW"; }

# UCI, as variables. UCI_OK=0 is a configuration that cannot be read at this
# moment, which is what a commit in progress looks like.
OPT_GATE=""
OPT_UNNUMBERED=""
NET_IFACES="wan wwan"
UCI_OK=1
hysteria_dialgate_uci_load() { [ "$UCI_OK" = 1 ]; }
hysteria_dialgate_option() {
	case "$2" in
	connectivity_gate) printf '%s' "$OPT_GATE" ;;
	unnumbered) printf '%s' "$OPT_UNNUMBERED" ;;
	TYPE)
		case " $NET_IFACES " in
		*" $1 "*) printf 'interface' ;;
		esac
		;;
	esac
	return 0
}

# connectivityd, as two answers: the three facts on disk, and whether its
# object is on the bus (0 listed, 1 not listed, 2 could not ask).
CONND=1
CONN_OBJECT=0
hysteria_dialgate_connectivityd() { [ "$CONND" = 1 ]; }
hysteria_dialgate_ubus_has() {
	case "$1" in
	connectivity) return "$CONN_OBJECT" ;;
	esac
	return 2
}

# The request for a fresh probe, recorded rather than sent.
hysteria_dialgate_recheck() {
	printf '[%s]' "$1" >> "$BASE/recheck.log"
	return 0
}
recheck_log() { cat "$BASE/recheck.log" 2>/dev/null; }

# The JSON state of the calling shell, the way jshn keeps it: one variable for
# each key, and JSON_UNSET listing them. Every netifd helper that sends a
# notification starts with json_init, which unsets each of them. The protocol
# handler keeps the interface configuration in that state from the start of a
# setup until ppp_generic_setup has read it, and the wait runs in that shell.
json_init() {
	local key
	for key in $JSON_UNSET; do
		unset "$key"
	done
	JSON_UNSET=""
}
json_seed() {
	J_V_username=operator
	J_V_mtu=1400
	JSON_UNSET="J_V_username J_V_mtu"
}
json_state() { printf '%s/%s' "${J_V_username-unset}" "${J_V_mtu-unset}"; }
JSON_UNSET=""

# netifd's helper, which the wait calls directly because it runs in netifd's
# own shell. It starts with json_init, as the shipped helper does.
proto_notify_error() {
	json_init
	printf '[%s=%s]' "$1" "$2" >> "$BASE/err.log"
	return 0
}
err_log() { cat "$BASE/err.log" 2>/dev/null; }

# /proc, as a scratch directory, so that the shipped reader of a command line
# is what runs. A handler is seeded the way netifd starts one.
hysteria_dialgate_proc_dir() { echo "$BASE/proc"; }
seed_proc() {
	local pid="$1"
	shift
	mkdir -p "$BASE/proc/$pid"
	printf '%s\000' "$@" > "$BASE/proc/$pid/cmdline"
}
seed_handler() {
	seed_proc "$1" /bin/sh ./hysteria.sh hysteria setup "$2" '{"proto":"hysteria"}'
}

CFG=hyena
UPL=wan
fail=0

chk() {
	if [ "$2" = "$3" ]; then
		echo "  ok   $1"
	else
		echo "  FAIL $1: got '$2' want '$3'"
		fail=1
	fi
}

# connectivityd's own files, written the way it writes them.
seed_uplink() {
	mkdir -p "$BASE/connectivity/uplink"
	{
		echo "# Written by connectivityd. Safe to source from a POSIX shell."
		echo "state='$2'"
		echo "previous='unknown'"
		echo "reason='$3'"
		echo "since='$NOW'"
	} > "$BASE/connectivity/uplink/$1"
}
seed_rollup() {
	mkdir -p "$BASE/connectivity"
	echo "$1" > "$BASE/connectivity/state"
	rm -f "$BASE/connectivity/reason"
	[ -z "$2" ] || echo "$2" > "$BASE/connectivity/reason"
}

record() { cat "$(hysteria_dialgate_wait_file "$CFG")" 2>/dev/null; }
record_field() {
	sed -n "s/^$1=//p" "$(hysteria_dialgate_wait_file "$CFG")" 2>/dev/null
}

# One tick. Time moves, the record as it stood during the tick is kept for the
# assertions, and on_tick lets a test change the world in the middle of a wait.
# FULL_AT confirms the uplink at that tick, because a wait with nothing to end
# it would run until the suite was killed -- which is the shipped behaviour.
SLEPT=0
FULL_AT=0
on_tick() { :; }
hysteria_dialgate_pause() {
	SLEPT=$((SLEPT + 1))
	NOW=$((NOW + HYSTERIA_DIALGATE_TICK))
	record > "$BASE/record.$SLEPT"
	on_tick
	if [ "$FULL_AT" != 0 ] && [ "$SLEPT" = "$FULL_AT" ]; then
		seed_uplink "$UPL" full ok
		seed_rollup full
	fi
	return 0
}
record_at() { sed -n "s/^$2=//p" "$BASE/record.$1" 2>/dev/null; }

reset() {
	rm -rf "$BASE"
	mkdir -p "$BASE"
	NOW=30
	OPT_GATE="$UPL"
	OPT_UNNUMBERED=""
	NET_IFACES="wan wwan"
	UCI_OK=1
	CONND=1
	CONN_OBJECT=0
	SLEPT=0
	FULL_AT=0
	on_tick() { :; }
	_HYSTERIA_DIALGATE_LIVE_DUE=""
	_HYSTERIA_DIALGATE_LIVE_MISSED=0
	json_seed
}

# The wait, with what it says kept for the assertions that read it.
run_wait() { hysteria_connectivity_wait "$CFG" 2> "$BASE/said"; }
said_count() {
	local n
	n=$(grep -c "$1" "$BASE/said" 2>/dev/null)
	case "$n" in
	"" | *[!0-9]*) n=0 ;;
	esac
	printf '%s' "$n"
}

# --- 1. the record of a wait --------------------------------------------------
#
# The wait is the usual way an interface is kept from dialling -- at boot and
# after every loss of the link -- and while it lasts there is no meta file and
# no hold record, so without a record of its own a status reader has nothing to
# show for an interface that is merely waiting.

reset
FULL_AT=3
run_wait
chk "1a. a record exists while the handler waits" \
	"$([ -s "$BASE/record.1" ] && echo yes || echo no)" "yes"
chk "1b. it names the shell that waits" "$(record_at 1 pid)" "$$"
chk "1c. and the uplink that governs" "$(record_at 1 uplink)" "wan"
chk "1d. and the second the wait began" "$(record_at 1 since)" "30"
chk "1e. with no state where none could be read" "$(record_at 1 state)" ""
chk "1f. it is removed when the wait ends" "$(record)" ""

# Refreshed when what it shows changes, and only then.
reset
FULL_AT=6
on_tick() { [ "$SLEPT" = 2 ] && seed_uplink "$UPL" portal portal_redirect; }
run_wait
chk "1g. the state is empty before a verdict" "$(record_at 2 state)" ""
chk "1h. and follows the verdict once there is one" "$(record_at 3 state)" "portal"
chk "1i. while the start of the wait stays where it was" "$(record_at 3 since)" "30"

# The rollup form has no name to give.
reset
OPT_GATE=""
seed_rollup portal
FULL_AT=2
run_wait
chk "1j. the rollup form records an empty uplink" "$(record_at 1 uplink)" ""
chk "1k. and the rollup's state" "$(record_at 1 state)" "portal"

# A wait that never waited leaves nothing, and clears what an earlier handler
# that was killed left behind.
reset
seed_uplink "$UPL" full ok
printf 'pid=1\nuplink=wan\nstate=portal\nsince=5\n' > "$(hysteria_dialgate_wait_file "$CFG")"
run_wait
chk "1l. a confirmed uplink is not waited for" "$SLEPT" "0"
chk "1m. and a record left by an earlier handler is cleared" "$(record)" ""

reset
OPT_GATE=0
printf 'pid=1\nuplink=wan\nstate=portal\nsince=5\n' > "$(hysteria_dialgate_wait_file "$CFG")"
run_wait
chk "1n. it is cleared when the gate is off, too" "$(record)" ""

# The reader's test. The record counts only while its pid is still the handler
# running setup for this interface.
reset
FULL_AT=2
LIVE=""
on_tick() {
	if [ "$SLEPT" = 1 ]; then
		seed_handler "$$" "$CFG"
		hysteria_dialgate_wait_live "$CFG" &&
			LIVE="live[$HY_DG_WAIT_PID|$HY_DG_WAIT_UPLINK|$HY_DG_WAIT_STATE|$HY_DG_WAIT_SINCE]"
	fi
}
run_wait
chk "1o. a reader sees a waiting handler, with its fields" \
	"$LIVE" "live[$$|wan||30]"

reset
chk "1p. no record is no wait" \
	"$(hysteria_dialgate_wait_live "$CFG" && echo live || echo absent)" "absent"

# netifd follows SIGTERM with SIGKILL, and a killed shell removes nothing.
reset
printf 'pid=4242\nuplink=wan\nstate=portal\nsince=5\n' > "$(hysteria_dialgate_wait_file "$CFG")"
chk "1q. a record whose handler is gone is treated as absent" \
	"$(hysteria_dialgate_wait_live "$CFG" && echo live || echo absent)" "absent"

# The pid was given to something else afterwards.
seed_proc 4242 /usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf
chk "1r. and so is one whose pid now belongs to another program" \
	"$(hysteria_dialgate_wait_live "$CFG" && echo live || echo absent)" "absent"

rm -rf "$BASE/proc"
seed_handler 4242 other
chk "1s. and one whose pid is a handler for a different interface" \
	"$(hysteria_dialgate_wait_live "$CFG" && echo live || echo absent)" "absent"

rm -rf "$BASE/proc"
seed_proc 4242 /bin/sh ./hysteria.sh hysteria teardown "$CFG"
chk "1t. and one whose pid is this interface's teardown" \
	"$(hysteria_dialgate_wait_live "$CFG" && echo live || echo absent)" "absent"

rm -rf "$BASE/proc"
seed_handler 4242 "$CFG"
chk "1u. while a live handler for this interface is a wait" \
	"$(hysteria_dialgate_wait_live "$CFG" && echo live || echo absent)" "live"

chk "1v. a name that could reach a path is refused" \
	"$(hysteria_dialgate_wait_live "../../etc" && echo live || echo absent)" "absent"

# The signal. This one blocks for real: the shipped tick is restored inside a
# subshell, which then sits in "wait" on a sleep far longer than the test, and
# is sent the signal netifd sends at teardown.
reset
(
	# shellcheck disable=SC1090
	. "$BASE.pause"
	HYSTERIA_DIALGATE_TICK=60
	hysteria_connectivity_wait "$CFG" 2>/dev/null
) &
waiter=$!
tries=0
while [ ! -s "$(hysteria_dialgate_wait_file "$CFG")" ] && [ "$tries" -lt 20 ]; do
	tries=$((tries + 1))
	sleep 1
done
chk "1w. the blocked handler has written its record" \
	"$([ -s "$(hysteria_dialgate_wait_file "$CFG")" ] && echo yes || echo no)" "yes"
kill -TERM "$waiter" 2>/dev/null
wait "$waiter"
chk "1x. SIGTERM ends it at once, with the status of that signal" "rc=$?" "rc=143"
chk "1y. and the record is removed on that way out as well" "$(record)" ""

# The reason netifd shows for an interface that waits. The helper that sends it
# empties the JSON state of the shell that calls it, and that state is the
# interface configuration the rest of setup reads after the wait: the user
# name, the password, the MTU, the pppd options.
reset
FULL_AT=3
run_wait
chk "1z. a handler that waits gives netifd the reason, once" \
	"$(err_log)" "[hyena=CONNECTIVITY_WAIT]"
chk "1z2. and its interface configuration is intact when the wait returns" \
	"$(json_state)" "operator/1400"

# The same stand-in, called in this shell, so that 1z2 is an assertion about
# where the wait calls it and not about a stand-in that changes nothing.
reset
proto_notify_error "$CFG" CONTROL
chk "1z3. the helper does empty the state of the shell that calls it" \
	"$(json_state)" "unset/unset"

reset
seed_uplink "$UPL" full ok
run_wait
chk "1z4. a wait that never waited gives netifd no reason" "$(err_log)" ""

# --- 2. the configuration is read again while waiting -------------------------
#
# connectivity_gate is not an option netifd knows, so changing it restarts
# nothing. A wait that read it once would leave the documented way out -- set
# it to 0 -- without effect in the one state an operator reaches for it.

reset
on_tick() { [ "$SLEPT" = 2 ] && OPT_GATE=0; }
FULL_AT=40
run_wait
chk "2a. a gate turned off during the wait ends it at the next reading" \
	"$SLEPT" "$HYSTERIA_DIALGATE_REPLAN_TICKS"
chk "2b. and says so" "$(said_count 'no longer applies')" "1"
chk "2c. with the record removed" "$(record)" ""

# Aimed at another uplink: the wait goes on, watching that one. The old uplink
# is confirmed after the new aim has been read, and must not end the wait.
reset
on_tick() {
	[ "$SLEPT" = 2 ] && OPT_GATE=wwan
	[ "$SLEPT" = 6 ] && seed_uplink wan full ok
	[ "$SLEPT" = 8 ] && seed_uplink wwan full ok
}
run_wait
chk "2d. a gate aimed elsewhere is not released by the old uplink" "$SLEPT" "8"
chk "2e. the record follows the new uplink" "$(record_at 6 uplink)" "wwan"
chk "2f. and the change is said once" "$(said_count 'now follows wwan instead of wan')" "1"

# Aimed at an uplink that is already confirmed: the wait ends there.
reset
seed_uplink wwan full ok
on_tick() { [ "$SLEPT" = 2 ] && OPT_GATE=wwan; }
run_wait
chk "2g. a gate aimed at a confirmed uplink ends the wait at that reading" \
	"$SLEPT" "$HYSTERIA_DIALGATE_REPLAN_TICKS"

# From a name to the rollup.
reset
seed_rollup full
on_tick() { [ "$SLEPT" = 2 ] && OPT_GATE=""; }
run_wait
chk "2h. and so does going back to the rollup when the rollup is full" \
	"$SLEPT" "$HYSTERIA_DIALGATE_REPLAN_TICKS"

# The daemon removed or disabled.
reset
on_tick() { [ "$SLEPT" = 2 ] && CONND=0; }
FULL_AT=40
run_wait
chk "2i. a daemon removed or disabled during the wait ends it" \
	"$SLEPT" "$HYSTERIA_DIALGATE_REPLAN_TICKS"
chk "2j. and the line names that rule" \
	"$(said_count 'not installed or not enabled')" "1"

# A configuration that cannot be read for a moment is no answer, and a wait
# that is already under way does not end on it.
reset
on_tick() {
	[ "$SLEPT" = 2 ] && UCI_OK=0
	[ "$SLEPT" = 8 ] && UCI_OK=1
}
FULL_AT=12
run_wait
chk "2k. an unreadable configuration does not end a wait under way" "$SLEPT" "12"

# Before the wait has started it is the other way round: a test that could not
# be run is never a reason to hold.
reset
UCI_OK=0
FULL_AT=3
run_wait
chk "2l. but it does stop one from starting" "$SLEPT" "0"

# A name nothing will ever publish a verdict for.
reset
OPT_GATE=wann
FULL_AT=3
run_wait
chk "2m. a named uplink that cannot exist is not waited for" "$SLEPT" "0"
chk "2n. and the log says which name" "$(log_count 'names .wann.,')" "1"

# An interface that exists and is down has no file either, and is waited for.
reset
FULL_AT=4
run_wait
chk "2o. an interface that is merely down is waited for" "$SLEPT" "4"

# A name connectivityd already publishes needs no section anywhere.
reset
NET_IFACES=""
seed_uplink "$UPL" portal portal_redirect
FULL_AT=2
run_wait
chk "2p. a published uplink is waited for whatever the configuration lists" \
	"$SLEPT" "2"

# Once the boot is over, a named uplink with no file is said, once.
reset
NOW=1000
FULL_AT=9
run_wait
chk "2q. a named uplink with no verdict after the boot is said once" \
	"$(said_count 'publishes no verdict for wan')" "1"

reset
FULL_AT=9
run_wait
chk "2r. and not during the boot, when no uplink has one yet" \
	"$(said_count 'publishes no verdict')" "0"

# Two WANs with no uplink named: the rollup is what the handler follows.
reset
OPT_GATE=""
seed_uplink wan portal portal_redirect
seed_uplink wwan full ok
seed_rollup full
run_wait
chk "2s. with two WANs and one confirmed, the rollup form does not wait" \
	"$SLEPT" "0"

# The interface made unnumbered while its handler waits. The gate does not
# cover such an interface, because netifd writes its "available" flag itself.
reset
on_tick() { [ "$SLEPT" = 2 ] && OPT_UNNUMBERED=lan; }
FULL_AT=40
run_wait
chk "2t. an interface made unnumbered during the wait ends it at the next reading" \
	"$SLEPT" "$HYSTERIA_DIALGATE_REPLAN_TICKS"
chk "2u. and says that the gate no longer applies" \
	"$(said_count 'no longer applies')" "1"
chk "2v. with the record removed" "$(record)" ""

# Aimed, while the handler waits, at a name nothing will ever publish a verdict
# for.
reset
on_tick() { [ "$SLEPT" = 2 ] && OPT_GATE=wann; }
FULL_AT=40
run_wait
chk "2w. a gate aimed at a name that cannot exist ends the wait at that reading" \
	"$SLEPT" "$HYSTERIA_DIALGATE_REPLAN_TICKS"
chk "2x. and the log says which name" "$(log_count 'names .wann.,')" "1"
chk "2y. with the record removed" "$(record)" ""

# --- 3. when no verdict can ever come -----------------------------------------
#
# The wait has no limit of time while connectivityd is running and able to
# measure. These are the cases where it is not, and the ones that only look
# like them.

# Stopped: installed, enabled, and not on the bus. The run directory is gone
# with it, so there is no file to read.
reset
NOW=1000
CONN_OBJECT=1
FULL_AT=60
run_wait
chk "3a. a stopped daemon ends the wait after consecutive absences" \
	"$SLEPT" "$(((HYSTERIA_DIALGATE_LIVE_MISSES - 1) * HYSTERIA_DIALGATE_REPLAN_TICKS))"
chk "3b. and the line names that rule" "$(said_count 'is not running')" "1"
chk "3c. with the record removed" "$(record)" ""

# Exiting at every start: it writes its instance file and the rollup each time
# and never reaches the bus. The files must not be read as a sign of life.
reset
NOW=1000
CONN_OBJECT=1
mkdir -p "$BASE/connectivity"
echo "0123456789abcdef" > "$BASE/connectivity/instance"
seed_rollup unknown
OPT_GATE=""
FULL_AT=60
run_wait
chk "3d. a daemon that exits at every start ends it the same way" \
	"$SLEPT" "$(((HYSTERIA_DIALGATE_LIVE_MISSES - 1) * HYSTERIA_DIALGATE_REPLAN_TICKS))"
chk "3e. under the same rule" "$(said_count 'is not running')" "1"

# One absence proves nothing: a reload stops the daemon and starts it again.
reset
NOW=1000
CONN_OBJECT=1
on_tick() { [ "$SLEPT" = 7 ] && CONN_OBJECT=0; }
FULL_AT=40
run_wait
chk "3f. a daemon that comes back is waited for" "$SLEPT" "40"

# Not during the boot, when the object is not there yet on a healthy router.
reset
NOW=30
CONN_OBJECT=1
FULL_AT=25
run_wait
chk "3g. an absent object during the boot allowance is not a release" \
	"$SLEPT" "25"

# A question that could not be asked is not an absence.
reset
NOW=1000
CONN_OBJECT=2
FULL_AT=40
run_wait
chk "3h. a bus that could not be asked never counts as absent" "$SLEPT" "40"

# Running, and saying it cannot probe.
for reason in curl_missing bind_failed no_probe no_status probe_unsupported \
	probe_broken probe_url_malformed probe_write_failed probe_read_failed \
	probe_no_memory probe_stalled; do
	reset
	seed_uplink "$UPL" unknown "$reason"
	FULL_AT=40
	run_wait
	chk "3i-$reason. 'unknown' for $reason ends the wait at once" "$SLEPT" "0"
	chk "3j-$reason. and the line names the rule and the uplink" \
		"$(said_count 'cannot probe wan')" "1"
done

# A plain "unknown" is a verdict on its way and keeps holding.
for reason in startup interface_up device_changed route_changed; do
	reset
	seed_uplink "$UPL" unknown "$reason"
	FULL_AT=11
	run_wait
	chk "3k-$reason. 'unknown' for $reason keeps waiting" "$SLEPT" "11"
done

# "unknown" with no reason at all, and no file at all, keep holding too.
reset
mkdir -p "$BASE/connectivity/uplink"
printf "state='unknown'\n" > "$BASE/connectivity/uplink/$UPL"
FULL_AT=7
run_wait
chk "3l. 'unknown' with no reason recorded keeps waiting" "$SLEPT" "7"

# A result from the wire is a measurement, whatever its token looks like.
reset
seed_uplink "$UPL" limited probe_failed
FULL_AT=7
run_wait
chk "3m. 'limited' is a measurement and keeps waiting" "$SLEPT" "7"

reset
seed_uplink "$UPL" unknown probe_failed
FULL_AT=7
run_wait
chk "3n. probe_failed is not a cannot-probe reason" "$SLEPT" "7"

# A token that is not in the list is one whose meaning is not known here.
reset
seed_uplink "$UPL" unknown probe_later
FULL_AT=7
run_wait
chk "3n2. a probe_ token that is not in the list keeps waiting" "$SLEPT" "7"

# The rollup carries its reason in a file of its own beside its state.
reset
OPT_GATE=""
seed_rollup unknown curl_missing
FULL_AT=40
run_wait
chk "3o. the rollup form ends when the rollup cannot be measured" "$SLEPT" "0"
chk "3p. and the line says so for any uplink" \
	"$(said_count 'cannot probe any uplink')" "1"

reset
OPT_GATE=""
seed_rollup unknown no_probe
seed_uplink wan unknown no_probe
seed_uplink wwan none no_default_route
FULL_AT=40
run_wait
chk "3q. the uplink files beside it change nothing" "$SLEPT" "0"

reset
OPT_GATE=""
seed_rollup unknown interface_up
seed_uplink wan unknown curl_missing
seed_uplink wwan unknown interface_up
FULL_AT=9
run_wait
chk "3r. a rollup still to be measured keeps waiting, whatever one uplink says" \
	"$SLEPT" "9"

reset
OPT_GATE=""
seed_rollup unknown
seed_uplink wan unknown curl_missing
FULL_AT=9
run_wait
chk "3s. and so does a rollup with no reason published" "$SLEPT" "9"

reset
OPT_GATE=""
seed_rollup portal curl_missing
FULL_AT=9
run_wait
chk "3t. and a rollup that is not 'unknown'" "$SLEPT" "9"

reset
OPT_GATE=""
seed_rollup unknown no_uplink
FULL_AT=9
run_wait
chk "3u. and a router with no uplink at all" "$SLEPT" "9"

# --- 4. asking for a fresh probe ----------------------------------------------
#
# connectivityd backs off between probes, up to a minute for a state that does
# not change. A handler that has just started waiting should not sit that out.

reset
FULL_AT=3
run_wait
chk "4a. a fresh probe is asked for when the wait begins" "$(recheck_log)" "[wan]"

reset
FULL_AT=$((HYSTERIA_DIALGATE_RECHECK_TICKS * 2 + 5))
run_wait
chk "4b. and again at most once in the recheck interval" \
	"$(recheck_log)" "[wan][wan][wan]"

reset
OPT_GATE=""
seed_rollup portal
FULL_AT=2
run_wait
chk "4c. the rollup form asks for every uplink" "$(recheck_log)" "[]"

reset
seed_uplink "$UPL" full ok
run_wait
chk "4d. a wait that never waited asks for nothing" "$(recheck_log)" ""

reset
seed_uplink "$UPL" chinamainland timeout
run_wait
chk "4e. chinamainland is allowed to dial without waiting" \
	"$([ -n "$(recheck_log)" ] || [ -n "$(cat "$OUT/notified" 2>/dev/null)" ] && echo waited || echo dialled)" "dialled"

reset
seed_uplink "$UPL" limited timeout
FULL_AT=2
run_wait
chk "4f. limited (domestic unreachable) holds the dial gate" \
	"$([ -n "$(recheck_log)" ] || [ -n "$(cat "$OUT/notified" 2>/dev/null)" ] && echo waited || echo dialled)" "waited"

# --- 5. the sweeper, looked after from the handler ----------------------------
#
# A sweeper that was killed is otherwise replaced only by the next connectivity
# announcement, and a daemon that is stopped makes none. Every setup of every
# hysteria interface is one more moment at which it can be put back.

reset
cat > "$BASE/frontend" <<'EOF'
#!/bin/sh
echo "$1" > "$(dirname "$0")/frontend.called"
EOF
chmod +x "$BASE/frontend"
hysteria_dialgate_frontend() { echo "$BASE/frontend"; }
seed_uplink "$UPL" full ok
run_wait
wait
chk "5a. with nothing held the front end is not started" \
	"$(cat "$BASE/frontend.called" 2>/dev/null)" ""

printf 'uplink=wan\nsince=1\nat=1\n' > "$(hysteria_dialgate_file other)"
run_wait
wait
chk "5b. with a hold recorded it is asked to ensure the sweeper" \
	"$(cat "$BASE/frontend.called" 2>/dev/null)" "ensure"

# --- 6. where the handler calls the wait --------------------------------------
#
# Every case above calls the wait itself. On a router it runs because
# proto_hysteria_setup calls it, and it has to be called before
# hysteria_links_stop: a wait that netifd ends with a signal must leave the
# interface's supervisors, its status file and its locks as it found them.
# The handler cannot be sourced here, so its set-up function is read as text.

reset
sed -n '/^proto_hysteria_setup() {$/,/^}$/p' "$FILES/hysteria.sh" > "$BASE/setup.txt"
first_line() {
	grep -n "$1" "$BASE/setup.txt" 2>/dev/null | sed -n '1s/:.*//p'
}
wait_calls=$(grep -c '^[[:space:]]*hysteria_connectivity_wait "\$config"$' "$BASE/setup.txt" 2>/dev/null)
wait_line=$(first_line '^[[:space:]]*hysteria_connectivity_wait "\$config"$')
stop_line=$(first_line '^[[:space:]]*hysteria_links_stop "\$config"$')
chk "6a. the set-up function was found in the shipped protocol handler" \
	"$([ -s "$BASE/setup.txt" ] && echo found || echo missing)" "found"
chk "6b. it calls the wait, one time" "$wait_calls" "1"
chk "6c. and it stops the interface's supervisors as well" \
	"$([ -n "$stop_line" ] && echo yes || echo no)" "yes"
chk "6d. the wait comes before the supervisors are stopped" \
	"$([ -n "$wait_line" ] && [ -n "$stop_line" ] && [ "$wait_line" -lt "$stop_line" ] && echo before || echo after)" \
	"before"

exit $fail
