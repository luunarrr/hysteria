#!/bin/sh
# Exercises the connectivity dial gate in files/hysteria-ppp-dialgatelib.
#
#   sh openwrt/net/hysteria2-ppp/tests/dialgate.sh
#
# Runs anywhere with a POSIX shell, and like the other suites it is worth
# running under more than one:
#
#   for sh in dash bash busybox\ sh; do $sh tests/dialgate.sh; done
#
# Almost everything in the gate is a refusal, and a refusal is invisible from
# outside: a rule that has stopped working looks exactly like a router where the
# situation never arose. So each section below sets up one such situation and
# checks that nothing happened.
#
# Four of them are the ones that cost an outage rather than a wrong status line:
#
#   Section 3  every verdict short of "full" holds, and only "full" releases.
#              That is the whole policy, and the assertions are that nothing
#              else -- not a repeat announcement, not the passage of time --
#              changes the answer.
#   Section 4  an interface that is already up is never held.
#              interface_set_available(false) is __interface_set_down(force): it
#              tears down a carrying session and flushes its addresses, so a
#              probe failing over the native WAN would take the healthy tunnel
#              with it.
#   Section 5  an interface the operator took down stays down. Lifting a hold
#              calls interface_set_up(), so a gate that held one would be what
#              started it.
#   Section 8  netifd is the authority. A hysteria interface left unavailable
#              with no gate file behind it is repaired, because nothing else on
#              the router would ever notice.

SELF_DIR=$(dirname "$0")
FILES="$SELF_DIR/../files"

BASE=$(mktemp -d) || exit 1
trap 'rm -rf "$BASE"' EXIT

# Every path the gate writes hangs off this one variable, which is exactly how
# the shipped code reads it -- there is no second code path for the suite. It is
# never set in production.
HYSTERIA_TEST_RUN_DIR="$BASE"
export HYSTERIA_TEST_RUN_DIR

# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-common"
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-statuslib"
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-dialgatelib"

# --- what the gate reads from outside itself, driven rather than discovered ---

# The statuslib's run directory, which is a second function from the gate's own
# and does not read HYSTERIA_TEST_RUN_DIR. Section 16 globs it for meta files, so
# left alone it would be asking the machine running the suite what the answer is
# -- and on a router that is /var/run, where the answer is the live interfaces.
hysteria_status_run_dir() { echo "$BASE"; }

# No syslog here, and nothing to learn from one.
hysteria_dialgate_log() { :; }

# Frozen, so that a test about the passage of time is a test rather than a race
# with the clock.
NOW=100000
hysteria_uptime() { echo "$NOW"; }

# UCI, as three variables. The real reader forks uci and this suite has no
# /etc/config/network to point it at; what is under test is what the gate does
# with the answer.
OPT_GATE=""
OPT_UNNUMBERED=""
# The load the real readers do before reading anything, stubbed out with the
# readers themselves. It is only reached by callers that read an option in the
# shell they were called from rather than through a command substitution --
# hysteria_dialgate_sweep and hysteria_dialgate_setup_plan -- and without this it
# fails on a machine with no /etc/config/network and takes the whole plan with it.
hysteria_dialgate_uci_load() { return 0; }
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

# The names /etc/config/network has an interface section for. A named uplink
# has to be one of these, or be published by connectivityd, before the handler
# will wait for it.
NET_IFACES="wan wwan wan2"

IFACES="hyena"
hysteria_dialgate_interfaces() { echo "$IFACES"; }

# Whether connectivityd is installed and permitted to run. The shipped test is
# three facts on disk -- /usr/sbin/connectivityd, an /etc/rc.d start symlink and
# connectivity.globals.enabled -- none of which exists on a machine running this
# suite, and none of which the suite could create without writing outside its
# scratch directory. Driven rather than discovered for exactly the reason netifd
# is: what has to be tested is what the gate does with the answer, and the answer
# is the difference between a router that waits and a router that dials.
CONND=1
hysteria_dialgate_connectivityd() { [ "$CONND" = 1 ]; }

# ubus, as two answers: whether the "connectivity" object is on the bus, in the
# three-valued form the gate asks it in (0 listed, 1 not listed, 2 could not
# ask), and whether netifd lists an interface, which follows IF_KNOWN below.
CONN_OBJECT=0
hysteria_dialgate_ubus_has() {
	case "$1" in
	connectivity) return "$CONN_OBJECT" ;;
	network.interface.*)
		[ "$IF_KNOWN" = 1 ] && return 0
		return 1
		;;
	esac
	return 2
}

# The request for a fresh probe, recorded rather than sent.
hysteria_dialgate_recheck() {
	printf '[%s]' "$1" >> "$BASE/recheck.log"
	return 0
}

# Which pids are the gate's own. The shipped test reads /proc/<pid>/cmdline for
# the front end's name, and every lock below is seeded with the pid of this
# suite or of a sleep, neither of which carries that name. Liveness is what
# those sections are about; tests/dialgate-hold.sh drives the shipped test.
hysteria_dialgate_pid_is_gate() { kill -0 "$1" 2>/dev/null; }

# netifd, as four variables. Overridden at the probe rather than at the ubus call
# below it so the suite needs no jsonfilter; what the three flags mean to the
# rules is the part worth testing, and the parse that produces them is one
# jsonfilter invocation.
IF_KNOWN=1
IF_UP=0
IF_PENDING=0
IF_AUTOSTART=1
IF_AVAILABLE=1
hysteria_dialgate_probe() {
	HY_DG_UP=""
	HY_DG_PENDING=""
	HY_DG_AUTOSTART=""
	HY_DG_AVAILABLE=""
	[ "$IF_KNOWN" = 1 ] || return 1
	HY_DG_UP="$IF_UP"
	HY_DG_PENDING="$IF_PENDING"
	HY_DG_AUTOSTART="$IF_AUTOSTART"
	HY_DG_AVAILABLE="$IF_AVAILABLE"
	return 0
}

# The JSON state of the calling shell, the way jshn keeps it: one variable for
# each key, and JSON_UNSET listing them. Every netifd helper that sends a
# notification starts with json_init, which unsets each of them. The protocol
# handler keeps the interface configuration in that state while it sets an
# interface up, so a notification sent from its own shell loses the
# configuration here exactly as it does on a router.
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

# What the gate told netifd, and what netifd would then be reporting. Recorded as
# a log so that a test can assert that nothing was said as easily as that
# something was.
#
# Into files rather than into variables, and that is not fussiness: half the
# assertions below run the code under test inside a command substitution to
# capture the refusal token it prints, which is a subshell, and a variable
# written there is lost when it exits. The bracketed form keeps the trailing
# separator, which command substitution would otherwise strip off the end.
#
# Each of them runs json_init first, as the netifd helper it stands for does.
hysteria_dialgate_set_available() {
	json_init
	printf '[%s=%s]' "$1" "$2" >> "$BASE/set.log"
	IF_AVAILABLE="$2"
	return 0
}
hysteria_dialgate_notify_error() {
	json_init
	printf '[%s=%s]' "$1" "$2" >> "$BASE/err.log"
	return 0
}
set_log() { cat "$BASE/set.log" 2>/dev/null; }
err_log() { cat "$BASE/err.log" 2>/dev/null; }
clear_log() { rm -f "$BASE/set.log" "$BASE/err.log"; }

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

# One field out of the gate file the code under test just wrote.
gate_field() {
	sed -n "s/^$1=//p" "$(hysteria_dialgate_file "$CFG")" 2>/dev/null
}

# connectivityd's own state files, written the way it writes them: key='value'
# for a shell to source, and a bare word for the rollup. The quoting matters --
# a reader that used _hysteria_read_kv on these would come back with the
# apostrophes attached and match nothing. A key whose value is not known is
# left out of the file, which is why there is no portal_host line here, and
# section 10 seeds a file with no "since".
seed_uplink() {
	local name="$1" state="$2" since="$3"
	mkdir -p "$BASE/connectivity/uplink"
	{
		echo "# Written by connectivityd. Safe to source from a POSIX shell."
		echo "state='$state'"
		echo "previous='unknown'"
		echo "reason='portal_body'"
		echo "since='$since'"
	} > "$BASE/connectivity/uplink/$name"
	echo "$state" > "$BASE/connectivity/state"
}

reset() {
	rm -rf "$BASE"
	mkdir -p "$BASE"
	NOW=100000
	OPT_GATE="$UPL"
	OPT_UNNUMBERED=""
	IFACES="$CFG"
	IF_KNOWN=1
	IF_UP=0
	IF_PENDING=0
	IF_AUTOSTART=1
	IF_AVAILABLE=1
	CONND=1
	CONN_OBJECT=0
	NET_IFACES="wan wwan wan2"
	_HYSTERIA_DIALGATE_LIVE_DUE=""
	_HYSTERIA_DIALGATE_LIVE_MISSED=0
	seed_uplink "$UPL" portal $((NOW - 60))
}

# The same, but with connectivityd installed and not yet having published
# anything at all. This is the state the whole "never dial until confirmed"
# policy exists for -- the first seconds of a boot, and the permanent state of a
# router whose uplink can never be measured -- and there is no way to reach it
# from reset() alone, which seeds a verdict.
reset_boot() {
	reset
	NOW=30
	rm -rf "$BASE/connectivity"
}

# --- 1. the ordinary hold ----------------------------------------------------

reset
chk "1a. a portal on the gated uplink holds the interface" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal; echo "rc=$?")" "rc=0"
chk "1b. the hold is recorded" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo yes || echo no)" "yes"
chk "1c. netifd was told to make it unavailable" "$(set_log)" "[hyena=0]"
chk "1d. and the operator was told why" "$(err_log)" "[hyena=CONNECTIVITY_WAIT]"
chk "1e. the uplink is recorded with the hold" "$(gate_field uplink)" "wan"

# A second announcement of the same state must not rewrite the record. A portal
# re-announces every thirty seconds, and "at" is when this interface stopped
# dialling; rewritten each time, the status page would say the hold had just been
# taken when it was taken an hour ago.
before=$(gate_field at)
NOW=$((NOW + 30))
chk "1f. a repeat announcement is a no-op" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal)" "held"
chk "1g. and does not re-anchor the record" "$(gate_field at)" "$before"

# --- 2. the gate is on unless the operator turned it off ---------------------

# The default is ON: hysteria2-ppp depends on connectivityd, so an operator who
# installs both and configures neither has a measurement available and asked
# not to dial into a network nobody has looked at. Section 2b below is the
# escape hatch, and it is the only thing that turns it off.
reset
OPT_GATE=""
chk "2a. an interface with no setting at all is armed" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal; echo "rc=$?")" "rc=0"
chk "2b. and netifd was told to hold it" "$(set_log)" "[hyena=0]"

# The escape hatch, which is the only thing that turns the whole feature off and
# is therefore the one spelling that must never stop working.
for off in 0 no off false disabled; do
	reset
	OPT_GATE="$off"
	chk "2b-$off. connectivity_gate '$off' turns the gate off" \
		"$(hysteria_dialgate_close "$CFG" "$UPL" portal)" "not_wanted"
	chk "2b-$off. and netifd was not spoken to at all" "$(set_log)" ""
done

# Armed on a different uplink. A router with two WANs must not have the tunnel
# built on one held because the other is behind a captive portal.
reset
OPT_GATE="wwan"
chk "2c. a portal on a different uplink is not this interface's problem" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal)" "not_wanted"

# The any-uplink form, which is what an operator who ticks a box means.
reset
OPT_GATE=1
chk "2d. the any-uplink form accepts whichever uplink announced" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal; echo "rc=$?")" "rc=0"

# RULE 1. "full" is the only confirmation, and it is the only state that never
# holds.
reset
chk "2e. a confirmed uplink never holds anything" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" full)" "confirmed"
chk "2f. and netifd was not spoken to for it" "$(set_log)" ""

# --- 3. every verdict short of "full" holds, and only "full" releases --------
#
# RULE 1, one verdict at a time, and this is the whole policy rather than a
# corner of it. There is no second arm and no deadline: an uplink that has not
# been measured and found to work is one this router will not dial over, however
# long it has been saying so. Dialling is a QUIC handshake across that same WAN,
# so a dial permitted "eventually" is a dial that fails and a link that flaps.

for state in portal limited none unknown "" wobbly; do
	reset
	chk "3a. '${state:-<nothing>}' holds the interface" \
		"$(hysteria_dialgate_close "$CFG" "$UPL" "$state"; echo "rc=$?")" "rc=0"
	chk "3b. '${state:-<nothing>}' was recorded as a hold" \
		"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo yes || echo no)" "yes"
	chk "3c. netifd was told to hold it for '${state:-<nothing>}'" \
		"$(set_log)" "[hyena=0]"
	chk "3d. and the operator gets one sentence for '${state:-<nothing>}'" \
		"$(err_log)" "[hyena=CONNECTIVITY_WAIT]"
done

# The passage of time changes nothing, which is the assertion the whole policy
# rests on. A portal re-announces every thirty seconds and netifd re-runs a
# protocol's setup script after every teardown with no backoff, so this is the
# ordinary case rather than a contrived one.
reset
hysteria_dialgate_close "$CFG" "$UPL" limited > /dev/null
clear_log
NOW=$((NOW + 100000))
chk "3e. an hour later the same verdict is still held" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" limited)" "held"
chk "3f. and nothing was said to netifd about it" "$(set_log)" ""
hysteria_dialgate_sweep
chk "3g. nor does the sweeper let go of it" "$(set_log)" ""
chk "3h. with the record kept" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo kept || echo gone)" "kept"

# And the one thing that does end it.
reset
hysteria_dialgate_close "$CFG" "$UPL" limited > /dev/null
clear_log
seed_uplink "$UPL" full "$NOW"
hysteria_dialgate_sweep
chk "3i. a confirmed uplink releases the interface" "$(set_log)" "[hyena=1]"
chk "3j. and drops the record with it" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo kept || echo gone)" "gone"

# --- 4. an interface that is already up --------------------------------------

# RULE 4. interface_set_available(false) is __interface_set_down(force), so this
# would tear down a carrying session and flush its addresses. A probe failing
# over the native WAN while the tunnel is healthy must not touch the tunnel.
reset
IF_UP=1
chk "4a. an interface that is up is never held" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal)" "up"
chk "4b. and netifd was not spoken to" "$(set_log)" ""

# The same from the sweeper's side, because an interface can come up on its own
# between two announcements and netifd is then the authority on what is held.
reset
IF_UP=1
IF_AVAILABLE=1
hysteria_dialgate_sweep
chk "4c. nor does the sweeper touch one that is up" "$(set_log)" ""

# --- 5. an interface the operator took down ----------------------------------

# RULE 5. Lifting a hold calls interface_set_up(), which honours autostart -- so a
# gate that held an interface the operator had taken down would be what started
# it again.
reset
IF_AUTOSTART=0
chk "5a. an interface with autostart off is never held" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal)" "no_autostart"
chk "5b. and netifd was not spoken to" "$(set_log)" ""

# --- 6. unnumbered, where netifd is a second writer --------------------------

# RULE 6. ppp.sh registers a host dependency for an unnumbered interface, and
# proto_ext_check_dependencies() sets the same flag from it. Two writers on one
# flag take turns undoing each other with no way for either to tell.
reset
OPT_UNNUMBERED="lan"
chk "6a. an unnumbered interface is never held" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal)" "unnumbered"
chk "6b. and netifd was not spoken to" "$(set_log)" ""

# The same rule from the sweeper's side: an unnumbered interface that netifd has
# made unavailable was made unavailable BY netifd, and repairing it would start
# an interface netifd has decided cannot run yet.
reset
OPT_UNNUMBERED="lan"
IF_AVAILABLE=0
hysteria_dialgate_sweep
chk "6c. and the sweeper does not repair netifd's own flag" "$(set_log)" ""

# --- 7. releasing --------------------------------------------------------------

reset
hysteria_dialgate_close "$CFG" "$UPL" portal
clear_log
hysteria_dialgate_open "$CFG"
chk "7a. open makes the interface available again" "$(set_log)" "[hyena=1]"
chk "7b. and removes the record" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo yes || echo no)" "no"

# Opening an interface that was never held says nothing to netifd. The package's
# prerm runs this over every interface on the router.
reset
clear_log
hysteria_dialgate_open "$CFG"
chk "7c. opening an interface that is not held is silent" "$(set_log)" ""

# Only "full" releases a hold on the strength of the verdict: an uplink that has
# gone from portal to limited has not been confirmed working, it has only stopped
# being recognisable as a portal.
reset
hysteria_dialgate_close "$CFG" "$UPL" portal
clear_log
seed_uplink "$UPL" limited "$NOW"
hysteria_dialgate_sweep
chk "7d. a verdict that is merely not a portal does not release" "$(set_log)" ""

reset
hysteria_dialgate_close "$CFG" "$UPL" portal
clear_log
seed_uplink "$UPL" full "$NOW"
hysteria_dialgate_sweep
chk "7d2. a confirmed uplink releases the interface" "$(set_log)" "[hyena=1]"

# connectivityd's state files disappearing is not the daemon disappearing: a
# daemon that is installed and running has simply not published yet, and that is
# the case the whole feature exists to wait through.
reset
hysteria_dialgate_close "$CFG" "$UPL" portal
clear_log
rm -rf "$BASE/connectivity"
hysteria_dialgate_sweep
chk "7e. state files going away is not a release on its own" "$(set_log)" ""

# The daemon itself going away is. Nothing will ever confirm this uplink, so the
# hold has nothing left to wait for, and the sweeper is the only thing that would
# ever notice -- a removed daemon sends no announcements, so the close path that
# makes the same decision is never reached again.
reset
hysteria_dialgate_close "$CFG" "$UPL" portal
clear_log
CONND=0
hysteria_dialgate_sweep
chk "7e2. connectivityd going away releases it" "$(set_log)" "[hyena=1]"
chk "7e3. and drops the record with it" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo kept || echo gone)" "gone"

# An uplink that loses its route entirely is held exactly like any other
# unconfirmed one. "none" is connectivityd saying there is no l3 device or no
# default route, which is the least confirmed a WAN can be.
reset
hysteria_dialgate_close "$CFG" "$UPL" portal
clear_log
seed_uplink "$UPL" none "$NOW"
NOW=$((NOW + 600))
hysteria_dialgate_sweep
chk "7f. an uplink that has lost its route is still held" "$(set_log)" ""

# --- 8. the sweeper verifies against netifd ----------------------------------

# RULE 7. Nothing else writes this flag for this protocol -- hysteria.sh registers
# no host dependencies, and with none registered netifd never touches "available"
# for an interface -- so an interface left unavailable with no gate file behind it
# is a hold whose record was lost, and nothing but this would ever undo it.
reset
IF_AVAILABLE=0
chk "8a. the sweeper has work to do" \
	"$(hysteria_dialgate_sweep; echo "rc=$?")" "rc=0"
chk "8b. and repairs an unavailable interface with no gate file" "$(set_log)" "[hyena=1]"

# And the other direction: netifd saying the interface is available while a gate
# file claims it is held. A netifd restart re-reads the configuration and starts
# every interface available, so the record can be left describing a hold that no
# longer exists over an interface that is up and carrying traffic.
reset
hysteria_dialgate_close "$CFG" "$UPL" portal
IF_AVAILABLE=1
clear_log
hysteria_dialgate_sweep
chk "8c. a record netifd does not agree with is dropped" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo yes || echo no)" "no"
chk "8d. without the interface being touched" "$(set_log)" ""

# Nothing held and nothing unavailable is the sweeper's exit condition, and it is
# checked against netifd rather than against its own files.
reset
chk "8e. an idle router gives the sweeper nothing to watch" \
	"$(hysteria_dialgate_sweep; echo "rc=$?")" "rc=1"

# A hold whose interface has been deleted from the configuration. netifd has
# forgotten it, so there is no flag left to clear, but the record would sit in
# the status output describing an interface that does not exist.
reset
hysteria_dialgate_close "$CFG" "$UPL" portal
IFACES=""
hysteria_dialgate_sweep
chk "8f. a record for an interface that is gone is dropped" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo yes || echo no)" "no"

# An interface netifd has never heard of is left entirely alone. Inventing an
# answer here is how a sweeper starts interfaces nobody asked it to.
reset
IF_KNOWN=0
chk "8g. an interface netifd does not know is refused" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal)" "unknown_interface"
chk "8h. and the sweeper leaves it alone" \
	"$(hysteria_dialgate_sweep; echo "rc=$?")" "rc=1"

# --- 9. names that reach a path ----------------------------------------------

# The uplink name arrives in a hotplug environment variable set by another
# package and is joined to /var/run/connectivity/uplink/<name>.
reset
chk "9a. a traversing uplink name is refused" \
	"$(hysteria_dialgate_close "$CFG" "../../etc" portal)" "invalid_uplink"
chk "9b. an uplink name with a metacharacter is refused" \
	"$(hysteria_dialgate_close "$CFG" "wan;reboot" portal)" "invalid_uplink"
chk "9c. a traversing interface name is refused" \
	"$(hysteria_dialgate_close "../../etc/passwd" "$UPL" portal)" "invalid_interface"

# --- 10. an uplink file with no usable "since" -------------------------------

# It is recorded and never acted on, so a missing or unusable one costs the status
# page a field and costs the hold nothing. Refusing on it would be a way to dial
# over a WAN that has not been confirmed, reached through a malformed file.
reset
mkdir -p "$BASE/connectivity/uplink"
printf "state='portal'\n" > "$BASE/connectivity/uplink/$UPL"
chk "10a. a portal with no start time is still held" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal; echo "rc=$?")" "rc=0"
chk "10b. with nothing recorded in its place" "$(gate_field since)" ""

reset
mkdir -p "$BASE/connectivity/uplink"
printf "state='portal'\nsince='banana'\n" > "$BASE/connectivity/uplink/$UPL"
chk "10c. and so is one whose start time is not a number" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal; echo "rc=$?")" "rc=0"
chk "10d. with nothing recorded there either" "$(gate_field since)" ""

# --- 12. the lock -------------------------------------------------------------

# Two overlapping verdicts interleaving as close(A) file, open(B) unlink, close(A)
# available=false leaves an interface held down with no gate file -- which nothing
# could then release, because the sweeper that would release it is started and
# kept alive by that file. The hotplug file starts each "apply" in the
# background and returns, so two of them do overlap.
reset
chk "12a. the lock can be taken" \
	"$(hysteria_dialgate_lock_acquire && echo taken)" "taken"
chk "12a2. and names the process that took it" \
	"$(readlink "$(hysteria_dialgate_lock)")" "$$"
# A lock that names this process's own pid. No caller asks for the lock while
# it holds it, so such a link is one an earlier process with this pid left
# behind, and a process that waited on it would wait on a lock only it can
# release. A command substitution has the pid of the shell that spawned it, so
# the attempt below is made by the owner.
chk "12b. a lock that names this process is taken as it stands, with no wait" \
	"$(hysteria_dialgate_lock_acquire && echo taken || echo refused)" "taken"
chk "12b2. and still names it" \
	"$(readlink "$(hysteria_dialgate_lock)")" "$$"
hysteria_dialgate_lock_release
chk "12c. releasing frees it" \
	"$([ -L "$(hysteria_dialgate_lock)" ] && echo held || echo free)" "free"

# A pid that is certainly gone: a child of this shell that has ended and been
# waited for. A literal number would be a guess about the machine running the
# suite, where any number may be a live process.
sleep 0 &
dead=$!
wait "$dead"

# A lock left behind by a process that was killed must be breakable, or the gate
# wedges shut forever, with nothing on the router able to release a standing hold
# and no way to tell that from the gate doing its job.
reset
# Seeded the way the code writes it: a symlink whose target is the owner's
# pid. That is the whole of the lock -- there is no second file, so there is no
# state between taken and free.
ln -s "$dead" "$(hysteria_dialgate_lock)"
chk "12d. a lock whose owner is gone is broken" \
	"$(hysteria_dialgate_lock_acquire && echo taken)" "taken"
hysteria_dialgate_lock_release

# ...and one whose owner is alive must not be. This is the case where breaking it
# would put two writers back on the same pair of files.
#
# A background sleep supplies a pid that is certainly alive and is certainly not
# ours. "$$" would not do for the second half: POSIX gives a subshell the pid of
# the shell that spawned it, so a lock seeded with $$ is a lock this shell owns,
# and the release below would correctly remove it.
reset
sleep 30 &
other=$!
ln -s "$other" "$(hysteria_dialgate_lock)"
chk "12e. a lock whose owner is alive is left alone" \
	"$(hysteria_dialgate_lock_acquire && echo taken || echo refused)" "refused"
hysteria_dialgate_lock_release
chk "12f. releasing a lock we do not own does nothing" \
	"$([ -L "$(hysteria_dialgate_lock)" ] && echo held || echo free)" "held"
kill "$other" 2>/dev/null
wait "$other" 2>/dev/null

# Something at the lock's path that is not a lock. A lock is a symlink naming
# its owner or it does not exist, so a plain file or a directory there has no
# owner that anything could read, and an acquire that waited on it would wait
# for good. A directory is the worse of the two: "ln -s" into one succeeds and
# takes nothing.
reset
: > "$(hysteria_dialgate_lock)"
chk "12g. a plain file where the lock goes does not wedge it" \
	"$(hysteria_dialgate_lock_acquire && echo taken || echo refused)" "taken"
hysteria_dialgate_lock_release

reset
mkdir -p "$(hysteria_dialgate_lock)"
chk "12h. nor does a directory there" \
	"$(hysteria_dialgate_lock_acquire && echo taken || echo refused)" "taken"
chk "12h2. and what is taken is a lock, naming its owner" \
	"$(readlink "$(hysteria_dialgate_lock)")" "$$"
hysteria_dialgate_lock_release

# And the same owner-is-gone case through the path that says "refused" when it
# is not broken, which is the ordinary case after a kill -9.
reset
ln -s "$dead" "$(hysteria_dialgate_lock)"
chk "12i. a dangling owner is broken" \
	"$(hysteria_dialgate_lock_acquire && echo taken || echo refused)" "taken"
hysteria_dialgate_lock_release

# --- 13. the sweeper must not strand a hold -------------------------------
#
# Three ways the sweeper could walk away from an interface netifd is still
# holding down. All three are unrecoverable from the router once they happen:
# hysteria_dialgate_held globs for the gate file, so with the record gone
# "dialgate open" -- the prerm path and the operator's own way out -- finds
# nothing to lift, ifup does nothing because interface_set_up() returns while
# available is false, and nothing anywhere says why. Only a netifd restart
# clears it.
#
# The sections above drive hysteria_dialgate_sweep with the held interface
# still in IFACES, which exercises the rules. This one exercises the loop around
# them.

reset
hysteria_dialgate_close "$CFG" "$UPL" portal >/dev/null
chk "13a. the hold stands to begin with" "$IF_AVAILABLE" "0"

# A config_load that failed, or an operator who edited /etc/config/network
# without reloading, or a name the validator rejects: all three reach the sweeper
# as an interface that is held but absent from the list. Releasing has to come
# before forgetting, because netifd still has the flag.
clear_log
IFACES=""
hysteria_dialgate_sweep
chk "13b. an interface that vanished from the list is released" "$(set_log)" "[hyena=1]"
chk "13c. and only then is its record dropped" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo kept || echo gone)" "gone"

# The same, but netifd will not take the release -- it still knows the interface
# and the call failed. Dropping the record here is what makes the hold permanent,
# so the record must survive and the sweeper must ask to be run again.
reset
hysteria_dialgate_close "$CFG" "$UPL" portal >/dev/null
IFACES=""
hysteria_dialgate_set_available() {
	json_init
	printf '[%s=%s]' "$1" "$2" >> "$BASE/set.log"
	return 1
}
chk "13d. a release netifd refuses keeps the sweeper alive" \
	"$(hysteria_dialgate_sweep && echo more || echo done)" "more"
chk "13e. and keeps the record, which is the only way back" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo kept || echo gone)" "kept"
# Put netifd back. reset() restores variables and files, not function
# definitions, so a stand-in left in place here would reshape every section
# after it: section 14 would run against a netifd that refuses every call.
hysteria_dialgate_set_available() {
	json_init
	printf '[%s=%s]' "$1" "$2" >> "$BASE/set.log"
	IF_AVAILABLE="$2"
	return 0
}

# netifd genuinely does not know the name any more. Nothing to release, and the
# record describes an interface that does not exist, so dropping it is right.
reset
hysteria_dialgate_close "$CFG" "$UPL" portal >/dev/null
IFACES=""
IF_KNOWN=0
hysteria_dialgate_sweep
chk "13f. a name netifd has forgotten does have its record dropped" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo kept || echo gone)" "gone"

# --- 14. a probe that did not answer is not an answer ----------------------
#
# hysteria_dialgate_probe fails whenever the ubus call fails, which happens for
# entirely ordinary reasons -- netifd restarting, ubusd momentarily gone, an
# ifup storm. The sweeper's return value is "is there still work", and reporting
# none while a gate file is on disk retires the sweeper: do_watchdog breaks its
# loop and exits, leaving the interface held with nothing left to release it.
#
# The sweeper is what notices the uplink being confirmed and what notices the
# gate being disarmed, so this is the difference between a hold that ends and one
# that does not. A netifd restart is the worst case and the most likely: it is
# exactly when RULE 7 needs to run, because a restarted netifd brings every
# interface back available=true with our gate file still recorded.
reset
hysteria_dialgate_close "$CFG" "$UPL" portal >/dev/null
chk "14a. a steady hold keeps the sweeper running" \
	"$(hysteria_dialgate_sweep && echo more || echo done)" "more"
IF_KNOWN=0
chk "14b. and so does one that could not be probed" \
	"$(hysteria_dialgate_sweep && echo more || echo done)" "more"
chk "14c. with the hold untouched" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo kept || echo gone)" "kept"

# The other half: with no gate file, an unprobeable interface really is nothing
# to watch, and saying otherwise would keep a sweeper alive forever on a router
# that has never gated anything.
reset
IF_KNOWN=0
chk "14d. but an unheld one that cannot be probed is not work" \
	"$(hysteria_dialgate_sweep && echo more || echo done)" "done"

# --- 15. disarming the gate releases what it is holding --------------------
#
# The per-sweep UCI reload exists so that the gate can be turned off while a
# hold is standing. It only delivers that if the sweeper acts on the answer
# before it looks at the uplink's state. An operator who turns a feature off
# and watches their interface stay down cannot tell that from the feature being
# broken.

reset
hysteria_dialgate_close "$CFG" "$UPL" portal >/dev/null
chk "15a. held while the gate is armed" "$IF_AVAILABLE" "0"
clear_log
OPT_GATE=0
hysteria_dialgate_sweep
chk "15b. turning the option off releases it" "$(set_log)" "[hyena=1]"
chk "15c. and drops the record" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo kept || echo gone)" "gone"

# Pointing the gate at a different uplink moves the hold rather than ending it:
# the interface is still gated, on a verdict that has yet to be "full". The
# record is rewritten for the uplink that governs it now, and a release follows
# only when that one is confirmed.
reset
hysteria_dialgate_close "$CFG" "$UPL" portal >/dev/null
clear_log
OPT_GATE="wan2"
hysteria_dialgate_sweep
chk "15d. re-aiming it at an unconfirmed uplink keeps the hold" "$(set_log)" ""
chk "15d2. and the record now names that uplink" "$(gate_field uplink)" "wan2"

reset
hysteria_dialgate_close "$CFG" "$UPL" portal >/dev/null
clear_log
OPT_GATE="wan2"
mkdir -p "$BASE/connectivity/uplink"
printf "state='full'\nsince='10'\n" > "$BASE/connectivity/uplink/wan2"
hysteria_dialgate_sweep
chk "15d3. re-aiming it at a confirmed uplink releases" "$(set_log)" "[hyena=1]"

# And the ordinary case still holds, so 15b is testing the option rather than
# the sweeper releasing everything it touches.
reset
hysteria_dialgate_close "$CFG" "$UPL" portal >/dev/null
clear_log
hysteria_dialgate_sweep
chk "15e. an armed gate over a live portal keeps holding" "$(set_log)" ""

# --- 17. never dial until confirmed, with no verdict at all -----------------
#
# Section 3 drives every verdict connectivityd can publish. This one drives the
# absence of any verdict, which is what a router looks like in the first seconds
# of a boot -- netifd is rc.d slot 20 and connectivityd is slot 21 -- and what it
# looks like for as long as an uplink cannot be measured at all.

reset_boot
chk "17a. an uplink nobody has looked at yet is held" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" unknown; echo "rc=$?")" "rc=0"
chk "17b. netifd was told to hold it" "$(set_log)" "[hyena=0]"
chk "17c. with no start time to record" "$(gate_field since)" ""

# netifd re-runs a protocol's setup script after every teardown with no backoff
# and no ceiling, so repeated attempts are the ordinary case and every one of
# them has to reach the same answer.
before=$(gate_field at)
for step in 1 2 3 4 5; do
	NOW=$((NOW + 10))
	chk "17d-$step. attempt $step is still held" \
		"$(hysteria_dialgate_close "$CFG" "$UPL" unknown)" "held"
done
chk "17e. and none of them re-anchored the record" "$(gate_field at)" "$before"

# The happy path: the router boots, waits a few seconds, connectivityd answers.
reset_boot
hysteria_dialgate_close "$CFG" "$UPL" unknown > /dev/null
clear_log
seed_uplink "$UPL" full "$NOW"
hysteria_dialgate_sweep
chk "17f. a full verdict releases the wait" "$(set_log)" "[hyena=1]"
chk "17g. and drops the record" \
	"$([ -f "$(hysteria_dialgate_file "$CFG")" ] && echo kept || echo gone)" "gone"

# The other way out, which is the operator's rather than the network's.
reset_boot
hysteria_dialgate_close "$CFG" "$UPL" unknown > /dev/null
clear_log
OPT_GATE=0
hysteria_dialgate_sweep
chk "17h. and disarming the gate releases it too" "$(set_log)" "[hyena=1]"

# --- 18. absent means dial ---------------------------------------------------
#
# The policy is only defensible where a verdict is coming. On a router with no
# connectivityd nothing ever arrives, so every state this holds on -- the empty
# string included -- would hold the interface down forever, waiting for a daemon
# that is not installed.
#
# "Absent" is the package removed with --force-depends or its service disabled,
# and it is deliberately NOT "the daemon has not registered on ubus yet": netifd
# is rc.d slot 20 and connectivityd is slot 21, so at the first setup of a cold
# boot the daemon has never answered on a router where it is about to.

reset_boot
CONND=0
chk "18a. with no connectivityd the interface dials" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" unknown)" "no_connectivityd"
chk "18b. and netifd is not spoken to" "$(set_log)" ""

# Including for a portal, which is the one verdict that could only have come from
# the daemon in the first place. If it is gone, so is anything that would ever
# lift the hold.
reset_boot
CONND=0
seed_uplink "$UPL" portal "$NOW"
chk "18c. nor is a portal acted on without a daemon to clear it" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal)" "no_connectivityd"

# The distinction that matters: installed but silent is not absent.
reset_boot
CONND=1
chk "18d. a daemon that is installed but has not answered still holds" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" unknown; echo "rc=$?")" "rc=0"

# --- 19. every refusal applies with no verdict at all -----------------------
#
# Each refusal holds for every state the gate holds on. Sections 4, 5 and 6
# test them against a portal; this tests them against a router with no verdict
# at all, because a rule that applies on one path and not on the other is a rule
# that is half there.

reset_boot
IF_UP=1
chk "19a. an interface that is up is never held" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" unknown)" "up"
chk "19b. and netifd was not spoken to" "$(set_log)" ""

# RULE 3. netifd runs the protocol handler's own wait as a setup script, and
# proto_set_available(false) against an interface in IFS_SETUP SIGTERMs that
# script where it stands. A verdict announced while the handler is waiting would
# therefore kill the thing already doing this job, and leave the operator looking
# at "interface / NO_DEVICE" instead of a reason from this package.
reset_boot
IF_PENDING=1
chk "19a2. an interface netifd is setting up is never held" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" unknown)" "setting_up"
chk "19b2. and netifd was not spoken to" "$(set_log)" ""
reset
IF_PENDING=1
chk "19c2. nor for a portal, which is the same script being killed" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" portal)" "setting_up"

reset_boot
IF_AUTOSTART=0
chk "19d. an interface with autostart off is never held" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" unknown)" "no_autostart"
chk "19e. and netifd was not spoken to" "$(set_log)" ""

reset_boot
OPT_UNNUMBERED="lan"
chk "19f. an unnumbered interface is never held" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" unknown)" "unnumbered"
chk "19g. and netifd was not spoken to" "$(set_log)" ""

reset_boot
OPT_GATE=0
chk "19i. and the escape hatch still turns it off" \
	"$(hysteria_dialgate_close "$CFG" "$UPL" unknown)" "not_wanted"
chk "19j. with netifd not spoken to" "$(set_log)" ""

reset_boot
chk "19k. a traversing uplink name is still refused" \
	"$(hysteria_dialgate_close "$CFG" "../../etc" unknown)" "invalid_uplink"

# --- 21. what the protocol handler asks before it dials ---------------------
#
# hysteria_dialgate_setup_plan is the entry point hysteria.sh blocks on, and it
# is the only part of the gate that runs while netifd is in the middle of a
# setup. It prints the uplink to watch, or fails -- and failing is what lets the
# dial proceed, so every refusal here is a fail-open path.

reset_boot
chk "21a. an unconfirmed uplink gives the handler a name to watch" \
	"$(hysteria_dialgate_setup_plan "$CFG")" "wan"

# The any-uplink form gives back an EMPTY name, meaning the global rollup, and
# still says "wait". The exit status is the whole of the answer here: a caller
# that read the empty line as "nothing to wait for" would turn every single-WAN
# router into one that never waits.
reset_boot
OPT_GATE=1
chk "21b. the any-uplink form resolves to the rollup and still waits" \
	"$(out=$(hysteria_dialgate_setup_plan "$CFG") && echo "wait[$out]" || echo dial)" \
	"wait[]"

# Every refusal, and each one means "dial now".
reset_boot
OPT_GATE=0
chk "21c. the escape hatch stops the handler waiting at all" \
	"$(hysteria_dialgate_setup_plan "$CFG" && echo wait || echo dial)" "dial"
reset_boot
CONND=0
chk "21d. so does having no connectivityd" \
	"$(hysteria_dialgate_setup_plan "$CFG" && echo wait || echo dial)" "dial"
reset_boot
OPT_UNNUMBERED="lan"
chk "21e. so does an unnumbered interface" \
	"$(hysteria_dialgate_setup_plan "$CFG" && echo wait || echo dial)" "dial"

# The verdict reader the handler polls with, which takes a resolved name and
# reads no UCI at all -- it runs once a tick inside netifd's setup script.
reset_boot
seed_uplink "$UPL" full 10
chk "21f. the handler's own reader sees a named uplink" \
	"$(hysteria_dialgate_verdict "$UPL")" "full"
chk "21g. and the rollup when there is no name" \
	"$(hysteria_dialgate_verdict "")" "full"
chk "21h. and refuses a name that could reach a path" \
	"$(hysteria_dialgate_verdict "../../etc"; echo "rc=$?")" "rc=1"

# --- 16. the front end --------------------------------------------------------
#
# Everything up to here drives the library. This section drives
# files/hysteria-ppp-dialgate: the announcement loop, the "open" entry point and
# the sweeper's process management. The front end sources its library only when
# the library's functions are not there yet, so the source-tree copy sourced at
# the top of this suite is the one it uses.
#
# 16c asserts that every announcement that finds a hold standing ensures the
# sweeper, and not only the announcement that takes the hold. A repeat portal
# announcement -- which is what arrives every thirty seconds for as long as the
# portal stands -- takes hysteria_dialgate_close's already-held branch. The
# sweeper is what notices the uplink being confirmed and what notices the gate
# being disarmed, and one that was killed has to be replaced by the next
# announcement, whichever branch that announcement takes.

reset

# Sourced with a positional parameter, because the front end dispatches on its
# own at the bottom of the file and a source with none would dispatch on this
# suite's -- which is no action at all, and its usage() exits. "open" over a
# scratch directory holding nothing lifts nothing and says nothing to netifd.
set -- open
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-dialgate"

# The sweeper as a counter. What is under test is do_apply's decision to ensure
# one, not the pid file handling underneath it, and a real sweeper started here
# would be a second writer on this scratch directory for the rest of the run.
SWEEP=0
watchdog_ensure() {
	SWEEP=$((SWEEP + 1))
	return 0
}

reset
SWEEP=0
do_apply "$UPL" portal
# On set.log rather than on IF_AVAILABLE: apply_one runs the close inside a
# command substitution to capture its refusal token, and a variable assigned in
# a subshell does not survive it. The log is a file for exactly this reason.
chk "16a. the first announcement holds the interface" "$(set_log)" "[hyena=0]"
chk "16b. and starts the sweeper" "$SWEEP" "1"

before=$(gate_field at)
NOW=$((NOW + 30))
SWEEP=0
do_apply "$UPL" portal
chk "16c. a repeat announcement still ensures the sweeper" "$SWEEP" "1"
chk "16d. and still does not re-anchor the record" "$(gate_field at)" "$before"

# The other direction, so that 16c is testing the standing hold rather than
# do_apply starting a sweeper on every announcement it is ever handed. A router
# that has never gated anything must run no extra process at all.
reset
OPT_GATE=0
SWEEP=0
do_apply "$UPL" portal
chk "16e. an announcement that holds nothing starts no sweeper" "$SWEEP" "0"

# The "open" guard. do_open hands each name to hysteria_dialgate_open, and for a
# name with no gate file that falls through to "netifd says unavailable, so set
# it available" -- the repair for a hold whose record was lost, and for any other
# interface on the router this package quietly starting somebody else's
# interface. An operator's typo is the whole of what it takes.
reset
IF_AVAILABLE=0
clear_log
chk "16f. open refuses a name that is not ours" \
	"$(do_open lan; echo "rc=$?")" "rc=1"
chk "16g. and says nothing to netifd about it" "$(set_log)" ""

# A hysteria interface that has been set up is ours whether or not it is holding
# anything, which is how an operator asks for RULE 7's repair by hand.
reset
IF_AVAILABLE=0
: > "$BASE/hysteria-$CFG.meta"
clear_log
chk "16h. open accepts a hysteria interface with no gate file" \
	"$(do_open "$CFG"; echo "rc=$?")" "rc=0"
chk "16i. and repairs the flag netifd was left holding" "$(set_log)" "[hyena=1]"

# And a gate file alone is enough, which is the removal path: by the time the
# prerm runs the interfaces have been torn down, so there is no meta file left
# and the gate file is the only thing that remembers the hold.
reset
hysteria_dialgate_close "$CFG" "$UPL" portal > /dev/null
clear_log
chk "16j. a held interface with no meta file is still ours" \
	"$(do_open "$CFG"; echo "rc=$?")" "rc=0"
chk "16k. and its hold is lifted" "$(set_log)" "[hyena=1]"

# --- 22. the wait the protocol handler actually blocks in -------------------
#
# hysteria_connectivity_wait is the entry point in files/hysteria.sh; the loop it
# enters is hysteria_dialgate_wait in the library. That file cannot be sourced
# here: its first two lines exit unless /usr/sbin/pppd and
# /usr/bin/hysteria2-ppp are present. The function is therefore cut out of the
# shipped text by name and sourced on its own -- not as good as sourcing the file,
# but far better than testing a copy, because what runs below is the same bytes
# the package installs.
#
# This is the riskiest thing in the feature. The wait has no limit of time while
# connectivityd is running and able to measure, so what is asserted here is that
# a confirmed uplink ends it, and that the cases which must not reach it never
# get that far: an operator who has turned the gate off, and a router with no
# connectivityd, both leave this function without waiting at all. The other
# things that end a wait, and the record it keeps, are in tests/dialgate-wait.sh.
#
# Every assertion below that enters the loop arms FULL_AT, because a wait with
# nothing to confirm it would run until the suite was killed. That is the
# shipped behaviour rather than a limitation of the test.
#
# Last in the file on purpose. It stubs "sleep", which
# hysteria_dialgate_lock_acquire also calls, and a stub left standing over
# section 12 would turn a test about waiting for a live lock into a spin.

reset_boot
sed -n '/^hysteria_connectivity_wait() {$/,/^}$/p' "$FILES/hysteria.sh" > "$BASE/wait.sh"
chk "22a. the wait was found in the shipped protocol handler" \
	"$([ -s "$BASE/wait.sh" ] && echo found || echo missing)" "found"
# shellcheck disable=SC1090
. "$BASE/wait.sh"

# Time passes only when the wait asks for it, which is what makes this a test
# rather than a race, and FULL_AT lets a verdict arrive in the middle of a wait
# rather than only before or after one.
SLEPT=0
FULL_AT=0
sleep() {
	SLEPT=$((SLEPT + 1))
	NOW=$((NOW + HYSTERIA_DIALGATE_TICK))
	[ "$FULL_AT" != 0 ] && [ "$SLEPT" = "$FULL_AT" ] && seed_uplink "$UPL" full "$NOW"
	return 0
}
# The wait's own tick is a background sleep and a "wait" on it, so that a
# signal reaches the handler at once. A shell function run in the background
# runs in a subshell, where the counters above would be lost, so the tick is
# pointed straight at the stub. tests/dialgate-wait.sh covers the signal.
hysteria_dialgate_pause() { sleep "$1"; }
# netifd's own helper, which the wait uses to put a reason on the interface while
# it is pending. The gate's two calls go through wrappers this suite already
# overrides; this one is called directly, because it is netifd's shell. It
# starts with json_init, as the shipped helper does.
proto_notify_error() {
	json_init
	printf '[%s=%s]' "$1" "$2" >> "$BASE/err.log"
	return 0
}

wait_reset() {
	reset_boot
	SLEPT=0
	FULL_AT=0
	json_seed
}

# An uplink that is already confirmed costs nothing: no wait, and nothing said to
# an operator about a delay that did not happen.
wait_reset
seed_uplink "$UPL" full 10
hysteria_connectivity_wait "$CFG" 2>/dev/null
chk "22b. a confirmed uplink is not waited for" "$SLEPT" "0"
chk "22c. and nothing is reported" "$(err_log)" ""

# The ordinary boot: nothing published yet, so the handler waits, and keeps
# waiting until a verdict arrives.
wait_reset
FULL_AT=4
hysteria_connectivity_wait "$CFG" 2>/dev/null
chk "22d. an unconfirmed uplink is waited for" "$SLEPT" "4"
chk "22e. and the operator is told why while it waits" \
	"$(err_log)" "[hyena=CONNECTIVITY_WAIT]"
chk "22f. said once rather than once a tick" \
	"$(err_log | tr -cd '[' | wc -c | tr -d ' ')" "1"
# The wait runs in the handler's own shell, which holds the interface
# configuration as JSON state from the start of setup until ppp_generic_setup
# has read it. The reason is given to netifd by a helper that empties the JSON
# state of the shell it is called in.
chk "22f2. and the interface configuration is intact after a wait that said it" \
	"$(json_state)" "operator/1400"

# A verdict arriving mid-wait ends it there, which is the whole point: the dial
# follows the confirmation rather than the clock.
wait_reset
FULL_AT=2
hysteria_connectivity_wait "$CFG" 2>/dev/null
chk "22g. a verdict arriving mid-wait ends it" "$SLEPT" "2"

# The escape hatch, from the one place it has to work.
wait_reset
OPT_GATE=0
hysteria_connectivity_wait "$CFG" 2>/dev/null
chk "22h. the escape hatch stops it waiting at all" "$SLEPT" "0"

# No connectivityd, no wait.
wait_reset
CONND=0
hysteria_connectivity_wait "$CFG" 2>/dev/null
chk "22i. and neither does a router with no connectivityd" "$SLEPT" "0"

# The any-uplink form, which is the ordinary single-WAN router and the one the
# plan answers with an EMPTY name. A caller that read that as "nothing to wait
# for" would never wait on any such router, and every assertion above would still
# pass -- they all name an uplink.
wait_reset
OPT_GATE=1
FULL_AT=2
hysteria_connectivity_wait "$CFG" 2>/dev/null
chk "22j. the rollup form waits too" "$SLEPT" "2"

exit $fail
