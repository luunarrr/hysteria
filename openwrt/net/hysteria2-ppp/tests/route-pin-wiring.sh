#!/bin/sh
# Exercises how the server route pin is switched on and off, and how the answer
# reaches each program that starts a client: the protocol handler in
# files/hysteria.sh, the link supervisor in files/hysteria-ppp-link and the
# dialer in files/hysteria-ppp-dial.
#
#   sh openwrt/net/hysteria2-ppp/tests/route-pin-wiring.sh
#
# Runs anywhere with a POSIX shell, and like the other suites it is worth
# running under more than one:
#
#   for sh in dash bash busybox\ sh; do $sh tests/route-pin-wiring.sh; done
#
# None of the three files can be sourced here. The handler exits unless pppd and
# the client are installed, and the other two are programs that claim a slot and
# start a link. So the parts under test are cut out of the shipped text by name
# and defined on their own, and a part that cannot be found fails the suite
# rather than passing it with nothing run.
#
#   Section 1  the handler reads "option nohostroute" and builds the pty
#              command of a single-server interface from it. Every way of not
#              getting an answer leaves the pin on.
#   Section 2  the supervisor gives each member's client the ledger of its own
#              slot, or nothing.
#   Section 3  the supervisor's trap sweeps the slot it holds and never every
#              slot of the interface.
#   Section 4  the dialer turns the flag into the ledger of the slot it claimed.

SELF_DIR=$(dirname "$0")
FILES="$SELF_DIR/../files"

BASE=$(mktemp -d) || exit 1
trap 'rm -rf "$BASE"' EXIT

# The ledger path hangs off this one variable, exactly as the shipped code
# reads it. It is never set in production.
HYSTERIA_TEST_RUN_DIR="$BASE"
export HYSTERIA_TEST_RUN_DIR

# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-common"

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

missing() {
	echo "  FAIL could not extract $1 from $2" >&2
	exit 1
}

# --- 1. the handler ----------------------------------------------------------

# The two parts of what the handler decides about the pin: the read of the flag,
# from its declaration to the end of its case, and the assignment that puts the
# ledger on the pty command line. The handler writes the meta file between them.
handler_text=$(sed -n \
	-e '/^[[:space:]]*local nohostroute route_pin=1$/,/^[[:space:]]*esac$/p' \
	-e '/^[[:space:]]*local pty_pin=""$/,/^[[:space:]]*pty_pin="HYSTERIA_PPP_ROUTE=/p' \
	"$FILES/hysteria.sh")
case "$handler_text" in
*'local nohostroute route_pin=1'*'pty_pin="HYSTERIA_PPP_ROUTE='*) ;;
*) missing "the route pin block" "$FILES/hysteria.sh" ;;
esac
eval "handler_pin() {
	local config=\"\$1\"
$handler_text
	printf '%s|%s' \"\$route_pin\" \"\$pty_pin\"
}"

# UCI, as two variables: whether the configuration loads, and what the option
# says.
UCI_LOADS=1
OPT_NOHOSTROUTE=""
config_load() { [ "$UCI_LOADS" = 1 ]; }
config_get() {
	[ "$1" = "$CFG" ] && [ "$2" = nohostroute ] || return 0
	printf '%s' "$OPT_NOHOSTROUTE"
}

PINNED="1|HYSTERIA_PPP_ROUTE='$BASE/hysteria-$CFG-1.pins' "

chk "1a. with the option unset the client is given the ledger of slot 1" \
	"$(handler_pin "$CFG")" "$PINNED"

for v in 1 yes on true; do
	OPT_NOHOSTROUTE="$v"
	chk "1b-$v. '$v' switches the pin off and adds nothing to the command" \
		"$(handler_pin "$CFG")" "0|"
done

for v in 0 no off false 2 enabled; do
	OPT_NOHOSTROUTE="$v"
	chk "1c-$v. '$v' leaves the pin on" "$(handler_pin "$CFG")" "$PINNED"
done

OPT_NOHOSTROUTE=1
UCI_LOADS=0
chk "1d. a configuration that cannot be read leaves the pin on" \
	"$(handler_pin "$CFG")" "$PINNED"
UCI_LOADS=1
OPT_NOHOSTROUTE=""

# The three places the answer goes. Each is one line of the handler, and a line
# that stopped carrying it would leave that path pinned or unpinned whatever the
# option said.
q="'"
chk "1e. the single-server pty command carries the assignment" \
	"$(grep -F -c "\$pty_pin/usr/bin/hysteria2-ppp client" "$FILES/hysteria.sh")" "1"
chk "1f. the dialer of a bundle's holder is given the flag" \
	"$(grep -F -c "HY_ROUTE_PIN=${q}\$route_pin${q} /usr/libexec/hysteria2-ppp-dial" "$FILES/hysteria.sh")" "1"
chk "1g. and so is the environment every member's supervisor reads" \
	"$(grep -F -c "hysteria_env_line HY_ROUTE_PIN \"\$route_pin\"" "$FILES/hysteria.sh")" "1"

env_text=$(sed -n '/^hysteria_env_line() {/,/^}/p' "$FILES/hysteria.sh")
[ -n "$env_text" ] || missing hysteria_env_line "$FILES/hysteria.sh"
eval "$env_text"
chk "1h. as a line a supervisor can source" \
	"$(hysteria_env_line HY_ROUTE_PIN 0)" "HY_ROUTE_PIN='0'"

# --- 2. the supervisor's options file ----------------------------------------

link_text=$(sed -n \
	-e '/^ppp_quote() {/,/^}/p' \
	-e '/^write_options() {/,/^}/p' \
	-e '/^cleanup() {/,/^}/p' \
	"$FILES/hysteria-ppp-link")
case "$link_text" in
*'ppp_quote() {'*'write_options() {'*'cleanup() {'*) ;;
*) missing "ppp_quote, write_options and cleanup" "$FILES/hysteria-ppp-link" ;;
esac
eval "$link_text"

# No syslog, and nothing to learn from one.
log() { :; }

# What the supervisor has in hand when it writes a member's options: its
# arguments, and the environment file the handler wrote.
CONFIG="$CFG"
OPTSFILE="$BASE/member.pppd"
ERRFILE="$BASE/member.err"
PPPDLOG=/dev/null
HY_PPPD_OPTIONS=""
HY_BUNDLE="hysteria-$CFG"
HY_EPDISC="local:hysteria-$CFG"
HY_LINK_MRU=1399
HY_BUNDLE_MTU=1393
HY_LCP_FAILURE=""
HY_IFNAME="hy-$CFG"
HY_USER=user
HY_PASS=pass

# Where the pty command of the options file points its client, by the ledger
# given as the argument.
pty_route() {
	case "$(sed -n 's/^pty //p' "$OPTSFILE" 2>/dev/null)" in
	*" HYSTERIA_PPP_ROUTE=$1 /usr/bin/hysteria2-ppp client "*) echo pinned ;;
	*HYSTERIA_PPP_ROUTE*) echo other ;;
	*" /usr/bin/hysteria2-ppp client "*) echo unpinned ;;
	*) echo missing ;;
	esac
}

HY_ROUTE_PIN=1
write_options 2
chk "2a. a member's client is given the ledger of its own slot" \
	"$(pty_route "$BASE/hysteria-$CFG-2.pins")" "pinned"
chk "2b. in a file only root can read" \
	"$(ls -l "$OPTSFILE" 2>/dev/null | cut -c1-10)" "-rw-------"
write_options 3
chk "2c. and another slot is given another ledger" \
	"$(pty_route "$BASE/hysteria-$CFG-3.pins")" "pinned"

HY_ROUTE_PIN=0
write_options 2
chk "2d. with the flag at zero the client is given none" \
	"$(pty_route "$BASE/hysteria-$CFG-2.pins")" "unpinned"

unset HY_ROUTE_PIN
write_options 2
chk "2e. and the same with no flag at all" \
	"$(pty_route "$BASE/hysteria-$CFG-2.pins")" "unpinned"

# --- 3. the supervisor's trap ------------------------------------------------

# Everything the trap calls, recorded in order. The sweep is the shipped one's
# name with its arguments, so that a sweep with no slot named is visible as one.
CALLS="$BASE/calls"
stop_pppd() { echo "stop" >> "$CALLS"; }
hysteria_pins_sweep() { echo "sweep $1 ${2:-every-slot}" >> "$CALLS"; }
hysteria_release_slot() { echo "release" >> "$CALLS"; }
hysteria_state_clear() { :; }
calls() {
	[ -f "$CALLS" ] || return 0
	tr '\n' ';' < "$CALLS"
}

# In a subshell: the trap ends in "exit".
run_cleanup() {
	rm -f "$CALLS"
	(
		SLOT="$1"
		state=running
		cleanup
	)
}

run_cleanup 2
chk "3a. a supervisor that holds a slot sweeps that slot, after pppd is gone" \
	"$(calls)" "stop;sweep $CFG 2;release;"

run_cleanup ""
chk "3b. a supervisor that holds none sweeps nothing" \
	"$(calls)" "stop;release;"

# --- 4. the dialer -----------------------------------------------------------

dial_text=$(sed -n '/^if \[ "\$HY_ROUTE_PIN" = 1 \]; then$/,/^fi$/p' "$FILES/hysteria-ppp-dial")
case "$dial_text" in
*'export HYSTERIA_PPP_ROUTE'*) ;;
*) missing "the route pin block" "$FILES/hysteria-ppp-dial" ;;
esac

# What a client started by the dialer finds in its environment. A child process
# is asked, because a variable that was set and not exported would look right
# from in here and never reach the client.
dial_route() {
	(
		unset HYSTERIA_PPP_ROUTE HY_ROUTE_PIN
		[ "$1" = unset ] || HY_ROUTE_PIN="$1"
		CONFIG="$CFG"
		SLOT="$2"
		eval "$dial_text"
		sh -c 'printf "%s" "${HYSTERIA_PPP_ROUTE-unset}"'
	)
}

chk "4a. with the flag set the client is given the ledger of the claimed slot" \
	"$(dial_route 1 3)" "$BASE/hysteria-$CFG-3.pins"
chk "4b. with the flag at zero the variable is not set at all" \
	"$(dial_route 0 3)" "unset"
chk "4c. and the same with no flag" "$(dial_route unset 3)" "unset"

exit $fail
