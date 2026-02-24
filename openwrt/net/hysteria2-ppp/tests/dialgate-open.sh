#!/bin/sh
# Exercises the two places the dial gate lets go of a hold: "dialgate open",
# which is what the package's prerm and postinst run, and the sweeper's decision
# about an interface that is no longer in the configuration.
#
#   sh openwrt/net/hysteria2-ppp/tests/dialgate-open.sh
#
# Runs anywhere with a POSIX shell, and like the other suites it is worth running
# under more than one:
#
#   for sh in dash bash busybox\ sh; do $sh tests/dialgate-open.sh; done
#
# Apart from tests/dialgate.sh, which is about the rules that decide whether to
# hold, because these two are about the opposite failure. Every rule there costs
# a wrong status line or a tunnel held down while its uplink is measured; both of
# these cost a hold that is never lifted at all -- available=false in netifd, ifup
# doing nothing because interface_set_up() returns while that flag is clear, no error
# anywhere to explain it, and on the removal path nothing left on the router that
# knows how to undo it. Only a netifd restart clears that.
#
#   Section 1  "open" takes the lock first, lists the holds inside it and stops
#              the sweeper last. The cases assert that a hold taken while "open"
#              was waiting for the lock is lifted with the rest, that a lift
#              netifd refuses keeps its record and leaves the sweeper running
#              to retry it, and that the sweeper is stopped only by "open" with
#              no names and only once nothing is held. Both callers in the
#              Makefile discard the return code, so nothing else would report
#              a lift that failed.
#   Section 2  a configuration that could not be read is not an empty one. The
#              cases assert that the sweeper releases a hold whose interface
#              is gone from UCI, and that a pass which could not load UCI -- a
#              concurrent "uci commit" is enough -- releases nothing, says so
#              once, and reports that there is still work to do.
#   Section 3  "open" reaches a hysteria interface that netifd has unavailable
#              with no record behind it, by name and with no names, and leaves
#              an unnumbered interface and a name that is not ours alone.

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

# --- what the gate reads from outside itself, driven rather than discovered ---

# The statuslib's run directory, which is a second function from the gate's own.
# interface_is_ours globs it for meta files, so left alone it would be asking the
# machine running this suite -- and on a router that is /var/run, where the
# answer is the live interfaces.
hysteria_status_run_dir() { echo "$BASE"; }

# connectivityd as installed, enabled, on the bus and able to measure, so that
# what releases a hold below is what the section says releases it and not the
# machine running the suite having no daemon. ubus answers for an interface
# from IF_KNOWN, in the three-valued form the gate asks it in.
hysteria_dialgate_connectivityd() { return 0; }
hysteria_dialgate_ubus_has() {
	case "$1" in
	connectivity) return 0 ;;
	network.interface.*)
		[ "$IF_KNOWN" = 1 ] && return 0
		return 1
		;;
	esac
	return 2
}

# The log, kept rather than discarded. Half of section 2 is about a line that
# says the opposite of the truth, and a suite that threw the log away could not
# see it.
hysteria_dialgate_log() { printf '%s: %s\n' "$1" "$2" >> "$BASE/log"; }
log_lines() { cat "$BASE/log" 2>/dev/null; }

# How many lines said it. Forced to a number rather than left as grep's output:
# grep prints "0" and exits non-zero when it matches nothing, and exits 2 with no
# output at all when the log has never been written, so neither "|| echo 0" nor
# the bare output is one figure.
log_count() {
	local n
	n=$(grep -c "$1" "$BASE/log" 2>/dev/null)
	case "$n" in
	"" | *[!0-9]*) n=0 ;;
	esac
	printf '%s' "$n"
}

NOW=100000
hysteria_uptime() { echo "$NOW"; }

OPT_GATE=""
OPT_UNNUMBERED=""
hysteria_dialgate_option() {
	case "$2" in
	connectivity_gate) printf '%s' "$OPT_GATE" ;;
	unnumbered) printf '%s' "$OPT_UNNUMBERED" ;;
	esac
	return 0
}

# UCI's answer AND whether it could be read, which is the whole of section 2.
# The shipped hysteria_dialgate_interfaces fails, printing nothing, when
# config_load did not happen; IFACES_OK=0 is that, and IFACES="" with IFACES_OK=1
# is UCI genuinely holding no hysteria interfaces. Those two must not be treated
# alike and the printed output cannot tell them apart.
IFACES="hyena"
IFACES_OK=1
hysteria_dialgate_interfaces() {
	[ "$IFACES_OK" = 1 ] || return 1
	echo "$IFACES"
}

IF_KNOWN=1
IF_UP=0
IF_AUTOSTART=1
IF_AVAILABLE=0
hysteria_dialgate_probe() {
	HY_DG_UP=""
	HY_DG_AUTOSTART=""
	HY_DG_AVAILABLE=""
	[ "$IF_KNOWN" = 1 ] || return 1
	HY_DG_UP="$IF_UP"
	HY_DG_AUTOSTART="$IF_AUTOSTART"
	HY_DG_AVAILABLE="$IF_AVAILABLE"
	return 0
}

# What the gate told netifd, into a file rather than a variable: half of what is
# asserted below happens inside a command substitution, and a variable written in
# a subshell does not survive it.
#
# SET_FAILS is the case both sections turn on -- netifd there and not taking the
# release. It is the one state from which a hold can still be lifted, and it is
# exactly where dropping the retrier makes it permanent.
#
# Both stand-ins start with json_init, as the netifd helpers they stand for do:
# jshn keeps the JSON state of a shell as one variable for each key with
# JSON_UNSET listing them, and json_init unsets each of them.
SET_FAILS=0
JSON_UNSET=""
json_init() {
	local key
	for key in $JSON_UNSET; do
		unset "$key"
	done
	JSON_UNSET=""
}
hysteria_dialgate_set_available() {
	json_init
	[ "$SET_FAILS" = 1 ] && return 1
	printf '[%s=%s]' "$1" "$2" >> "$BASE/set.log"
	IF_AVAILABLE="$2"
	return 0
}
hysteria_dialgate_notify_error() {
	json_init
	return 0
}
set_log() { cat "$BASE/set.log" 2>/dev/null; }
clear_log() { rm -f "$BASE/set.log" "$BASE/log"; }

CFG=hyena
LATE=""

# A concurrent announcement, injected at the one instant this suite cannot
# otherwise reach: while do_open is asking for the lock. The hotplug file
# starts "apply" in the background and returns, so an "apply" can hold the
# lock, and take a hold under it, at the moment "open" asks.
#
# The lock this creates is the same object the shipped acquire creates -- a
# symlink whose target is the owner's pid -- so the release do_open performs
# afterwards is the real one. The retry and stale-owner reaping the shipped
# acquire wraps around it are tested in dialgate.sh section 12 and are not what
# is under test here.
hysteria_dialgate_lock_acquire() {
	if [ -n "$LATE" ]; then
		seed_hold "$LATE"
		LATE=""
	fi
	ln -s "$$" "$(hysteria_dialgate_lock)" 2>/dev/null
}

fail=0

chk() {
	if [ "$2" = "$3" ]; then
		echo "  ok   $1"
	else
		echo "  FAIL $1: got '$2' want '$3'"
		fail=1
	fi
}

# A hold as hysteria_dialgate_close writes one, seeded directly so that a test
# about releasing does not have to satisfy every rule about taking.
seed_hold() {
	local name="$1"
	{
		echo "uplink=wan"
		echo "since=$((NOW - 60))"
		echo "at=$((NOW - 60))"
	} > "$(hysteria_dialgate_file "$name")"
}

held_set() {
	hysteria_dialgate_held | tr '\n' ' ' | sed 's/ $//'
}

reset() {
	rm -rf "$BASE"
	mkdir -p "$BASE"
	NOW=100000
	OPT_GATE=wan
	OPT_UNNUMBERED=""
	IFACES="$CFG"
	IFACES_OK=1
	IF_KNOWN=1
	IF_UP=0
	IF_AUTOSTART=1
	IF_AVAILABLE=0
	SET_FAILS=0
	LATE=""
	_HYSTERIA_DIALGATE_UCI_SAID=0
	mkdir -p "$BASE/connectivity/uplink"
	echo "state='portal'" > "$BASE/connectivity/uplink/wan"
	echo "since='$((NOW - 60))'" >> "$BASE/connectivity/uplink/wan"
	echo portal > "$BASE/connectivity/state"
}

# The front end, sourced with a positional parameter because it dispatches at the
# bottom of the file and a source with none would dispatch on this suite's.
reset
set -- open
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-dialgate"

# The sweeper as a counter rather than a process. What is under test is do_open's
# decision to stop one, not the pid file handling underneath it, and a real
# sweeper started here would be a second writer on this scratch directory for the
# rest of the run.
STOPPED=0
watchdog_stop() {
	STOPPED=$((STOPPED + 1))
	return 0
}

# --- 1. "open" lifts what is held at the moment it holds the lock ------------

# The ordinary case first, so that everything below is a departure from something
# that works rather than from nothing.
reset
seed_hold "$CFG"
clear_log
chk "1a. open with no arguments lifts a recorded hold" \
	"$(do_open; echo "rc=$?")" "rc=0"
chk "1b. netifd was told to make it available again" "$(set_log)" "[hyena=1]"
chk "1c. and the record is gone" "$(held_set)" ""

# A hold taken in the window between deciding what to lift and holding the lock.
# Enumerated before the acquire it is not in the list, so it is never lifted --
# and this is the removal path, so nothing will ever announce at that interface
# again.
reset
seed_hold "$CFG"
LATE=late
clear_log
do_open
chk "1d. a hold taken while open was waiting for the lock is still lifted" \
	"$(set_log)" "[hyena=1][late=1]"
chk "1e. and nothing is left holding a gate" "$(held_set)" ""

# The sweeper is the retrier. Stopped before the lifts are attempted, a lift that
# fails has nothing left to come back to it -- and both callers in the Makefile
# discard this function's return code, so the failure is silent.
reset
seed_hold "$CFG"
SET_FAILS=1
STOPPED=0
clear_log
# In this shell rather than inside a command substitution, unlike 1a above: what
# 1h asks about is a counter the function increments, and a subshell would carry
# that increment away with it. The return code is taken from $? for the same
# reason.
do_open
rc=$?
chk "1f. a lift netifd refuses is reported as a failure" "rc=$rc" "rc=1"
chk "1g. and the record is kept, because the hold can still be lifted" \
	"$(held_set)" "hyena"
chk "1h. and the sweeper is left alive to retry it" "$STOPPED" "0"

# And the other direction, so that 1h is testing "something is still held"
# rather than do_open having simply stopped stopping the sweeper. An upgrade
# replaces this script under a running sweeper, which a shell reading its script
# incrementally does not survive, so once nothing is held it does have to go.
reset
seed_hold "$CFG"
STOPPED=0
clear_log
do_open
chk "1i. with everything lifted the sweeper is stopped" "$STOPPED" "1"

reset
STOPPED=0
clear_log
do_open
chk "1j. and on a router holding nothing at all it is stopped too" "$STOPPED" "1"

# Naming interfaces is not the removal path and must not touch the sweeper: an
# operator lifting one hold by hand is not asking for the enforcer of the others
# to be shut down.
reset
seed_hold "$CFG"
seed_hold other
STOPPED=0
clear_log
do_open "$CFG"
chk "1k. naming one interface lifts only that one" "$(set_log)" "[hyena=1]"
chk "1l. and leaves the other held" "$(held_set)" "other"
chk "1m. and does not stop the sweeper" "$STOPPED" "0"

# --- 2. a configuration that could not be read is not an empty one -----------

# The sweeper releases a hold whose interface is no longer in UCI, because the
# record would otherwise describe an interface that does not exist. That is
# right, and it is right only when the list is real.
reset
seed_hold "$CFG"
IFACES=""
clear_log
hysteria_dialgate_sweep
chk "2a. an interface really deleted from UCI is released" "$(set_log)" "[hyena=1]"
chk "2b. and its record dropped" "$(held_set)" ""
chk "2c. and it is said once, in those words" \
	"$(log_count 'no longer configured')" "1"

# The same list, arrived at because config_load failed. Nothing about this router
# has changed: the interface is configured, it is held, and the operator is in
# the middle of a "uci commit".
reset
seed_hold "$CFG"
IFACES_OK=0
clear_log
hysteria_dialgate_sweep
chk "2d. a configuration that could not be read releases nothing" "$(set_log)" ""
chk "2e. and the hold stands" "$(held_set)" "hyena"
chk "2f. and nothing claims the interface is no longer configured" \
	"$(log_count 'no longer configured')" "0"

# The sweeper has to survive the pass. It is what notices the uplink being
# confirmed and what notices the gate being disarmed, so one that exited over a
# transient uci error would leave the hold standing until something else
# announced a state -- and with connectivityd stopped, nothing ever would.
reset
seed_hold "$CFG"
IFACES_OK=0
clear_log
hysteria_dialgate_sweep
chk "2g. and the pass reports there is still work to do" "rc=$?" "rc=0"

# Said once and not once per tick. The sweeper comes back on every tick, and a
# line for each one would push everything else out of the log ring.
reset
seed_hold "$CFG"
IFACES_OK=0
clear_log
hysteria_dialgate_sweep
hysteria_dialgate_sweep
hysteria_dialgate_sweep
chk "2h. the complaint is made once for a run of failures" \
	"$(log_count 'could not read the network configuration')" "1"

# And again once it has cleared, because the next fault is a new one.
IFACES_OK=1
hysteria_dialgate_sweep
IFACES_OK=0
hysteria_dialgate_sweep
chk "2i. and again after a pass that could read it" \
	"$(log_count 'could not read the network configuration')" "2"

# The hold is still lifted once UCI comes back. Nothing above is worth having if
# the pass that was abandoned never resumes: abandoning is only the right answer
# because the sweeper returns.
#
# The portal clearing is what the next pass has to act on, rather than the gate
# being disarmed, because that is the release every hold is expected to end with
# and it does not depend on what an unset "connectivity_gate" means.
reset
seed_hold "$CFG"
IFACES_OK=0
hysteria_dialgate_sweep
echo "state='full'" > "$BASE/connectivity/uplink/wan"
echo full > "$BASE/connectivity/state"
IFACES_OK=1
IFACES="$CFG"
clear_log
hysteria_dialgate_sweep
chk "2j. the pass after the fault decides what the abandoned one would have" \
	"$(set_log)" "[hyena=1]"
chk "2k. and the record goes with it" "$(held_set)" ""

# --- 3. a hold whose record was lost ----------------------------------------
#
# netifd has the interface unavailable and nothing on disk says why. No sweeper
# is running, because a sweeper is started for a record, and an interface that
# is held down has no meta file either. The configuration is then the only
# thing that still says the interface is this package's, and "open" has to
# accept it, with a name and without one.

reset
clear_log
chk "3a. open by name accepts a configured interface with no record" \
	"$(do_open "$CFG"; echo "rc=$?")" "rc=0"
chk "3b. and makes it available again" "$(set_log)" "[hyena=1]"

reset
clear_log
do_open
chk "3c. open with no arguments reaches it too" "$(set_log)" "[hyena=1]"

# An interface netifd already has available is not spoken to, so going over
# every configured interface changes nothing on a router where no record was
# lost.
reset
IF_AVAILABLE=1
clear_log
do_open
chk "3d. an available interface is left alone" "$(set_log)" ""

# netifd's own host dependency writes the flag of an unnumbered interface, and
# setting it available would start an interface netifd decided cannot run yet.
reset
OPT_UNNUMBERED=lan
clear_log
chk "3e. an unnumbered interface is refused by name" \
	"$(do_open "$CFG"; echo "rc=$?")" "rc=1"
chk "3f. and is not touched" "$(set_log)" ""

reset
OPT_UNNUMBERED=lan
clear_log
chk "3g. with no arguments it is passed over without an error" \
	"$(do_open; echo "rc=$?")" "rc=0"
chk "3h. and is not touched either" "$(set_log)" ""

# A record always wins: a held interface is ours whatever its options say now.
reset
seed_hold "$CFG"
OPT_UNNUMBERED=lan
clear_log
do_open
chk "3i. a recorded hold is lifted even when the option was added since" \
	"$(set_log)" "[hyena=1]"

# A name that is in neither place is still refused.
reset
clear_log
chk "3j. a name that is not a hysteria interface is still refused" \
	"$(do_open lan; echo "rc=$?")" "rc=1"
chk "3k. and nothing is said to netifd about it" "$(set_log)" ""

exit $fail
