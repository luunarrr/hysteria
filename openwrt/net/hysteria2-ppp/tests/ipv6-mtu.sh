#!/bin/sh
# Exercises what the protocol handler does when the link MRU gives an interface
# too small for IPv6, and how each launcher gives the client the key of its
# configuration.
#
#   sh openwrt/net/hysteria2-ppp/tests/ipv6-mtu.sh
#
# Runs anywhere with a POSIX shell, and like the other suites it is worth
# running under more than one:
#
#   for sh in dash bash busybox\ sh; do $sh tests/ipv6-mtu.sh; done
#
# IPv6 needs an interface MTU of 1280. A single link gives an interface MTU
# equal to its link MRU; a bundle gives six octets less, so it needs a link MRU
# of 1286. Below that the tunnel still comes up for IPv4, IPv6 is turned off for
# the bring-up, and the reason is said. The link MRU is never raised to make
# room: a frame above what the link carries is dropped without a message.
#
#   Section 1  the decision, at each side of both limits.
#   Section 2  what the handler does with it: the configuration object, the
#              log line, the netifd error, and no block of the restart. The
#              stand-ins of the netifd functions clear the configuration object
#              of the shell that calls them, as the real ones do.
#   Section 3  what goes into the meta file.
#   Section 4  where the handler calls all of this, and a run of the teardown
#              function.
#   Section 5  the launchers give the client the record and its key together,
#              or neither, and the single-server command holds no key.

SELF_DIR=$(dirname "$0")
FILES="$SELF_DIR/../files"

BASE=$(mktemp -d) || exit 1
trap 'rm -rf "$BASE"' EXIT

HYSTERIA_TEST_RUN_DIR="$BASE"
export HYSTERIA_TEST_RUN_DIR

# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-common"

hysteria_meta_file() { echo "$BASE/hysteria-$1.meta"; }
hysteria_slot_yaml() { echo "$BASE/hysteria-$1-$2.yaml"; }

# The key is made with md5sum, which a router always has. A development machine
# can lack the command, so it is replaced there by one that gives a digest of
# the same kind.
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

# has <description> <text> <part>: the text contains the part.
has() {
	case "$2" in
	*"$3"*) echo "  ok   $1" ;;
	*)
		echo "  FAIL $1: '$3' is not in '$2'"
		fail=1
		;;
	esac
}

# lacks <description> <text> <part>: the text does not contain the part.
lacks() {
	case "$2" in
	*"$3"*)
		echo "  FAIL $1: '$3' is in '$2'"
		fail=1
		;;
	*) echo "  ok   $1" ;;
	esac
}

missing() {
	echo "  FAIL could not extract $1 from $2" >&2
	exit 1
}

# --- 1. the decision ----------------------------------------------------------

# decide <link MRU> <1 for a bundle> <ipv6 option>: state, need and interface
# MTU, and the status.
decide() {
	hysteria_ipv6_mtu_state "$1" "$2" "$3"
	printf '%s|%s|%s|%s' "$?" "$HYSTERIA_IPV6_STATE" "$HYSTERIA_IPV6_NEED" "$HYSTERIA_DEV_MTU"
}

chk "1a. a single link at 1279 is too small" "$(decide 1279 0 "")" "0|too_small|1280|1279"
chk "1b. a single link at 1280 is large enough" "$(decide 1280 0 "")" "0|ok|1280|1280"
chk "1c. a single link at 1285 is large enough" "$(decide 1285 0 "")" "0|ok|1280|1285"
chk "1d. a bundle at 1285 is too small" "$(decide 1285 1 "")" "0|too_small|1286|1279"
chk "1e. a bundle at 1286 is large enough" "$(decide 1286 1 "")" "0|ok|1286|1280"
chk "1f. a bundle at 1279 is too small" "$(decide 1279 1 "")" "0|too_small|1286|1273"
chk "1g. a bundle at 1280 is too small" "$(decide 1280 1 "")" "0|too_small|1286|1274"
chk "1h. a single link at 1390" "$(decide 1390 0 "")" "0|ok|1280|1390"
chk "1i. a bundle at 1390" "$(decide 1390 1 "")" "0|ok|1286|1384"
chk "1j. a single link at 576" "$(decide 576 0 "")" "0|too_small|1280|576"
chk "1k. a bundle at 576" "$(decide 576 1 "")" "0|too_small|1286|570"

# The operator's own choice is a state of its own, whatever the MTU.
chk "1l. ipv6 0 is off at a large MTU" "$(decide 1390 1 0)" "0|off|1286|1384"
chk "1m. and off at a small one, not too small" "$(decide 1239 1 0)" "0|off|1286|1233"
for v in 1 auto yes; do
	chk "1n-$v. ipv6 '$v' is not off" "$(decide 1390 0 "$v")" "0|ok|1280|1390"
done

# A link MRU that is not a number has no state. Nothing is put in its place.
chk "1o. no link MRU gives no state" "$(decide "" 1 "")" "1|||"
chk "1p. nor does one that is not a number" "$(decide 13x0 0 "")" "1|||"
chk "1q. nor one with a leading zero" "$(decide 01390 0 "")" "1|||"
chk "1r. nor one too long to be an MRU" "$(decide 1234567 0 "")" "1|||"

# --- 2. what the handler does -------------------------------------------------

handler_text=$(sed -n \
	-e '/^hysteria_ipv6_apply() {/,/^}/p' \
	-e '/^hysteria_meta_mtu() {/,/^}/p' \
	-e '/^hysteria_meta_route_pin() {/,/^}/p' \
	-e '/^hysteria_pty_mtu_env() {/,/^}/p' \
	"$FILES/hysteria.sh")
case "$handler_text" in
*'hysteria_ipv6_apply() {'*'hysteria_meta_mtu() {'*'hysteria_meta_route_pin() {'*'hysteria_pty_mtu_env() {'*) ;;
*) missing "hysteria_ipv6_apply, hysteria_meta_mtu, hysteria_meta_route_pin and hysteria_pty_mtu_env" "$FILES/hysteria.sh" ;;
esac
eval "$handler_text"

# netifd and syslog. The configuration object is a set of shell variables, as
# it is in jshn: JSON_<name> holds a field and JSON_ADDED lists what the handler
# added. json_init clears all of them in the shell that calls it, and each
# stand-in of a netifd function that sends a notification starts with json_init,
# as the real one does. What was sent is in files, which a subshell also writes.
JSON_FIELDS="ipv6 username password authfail pppname norelease keepalive_adaptive mtu"
JSON_ADDED=""
LOGGED="$BASE/logged"
ERRORS="$BASE/errors"
BLOCKS="$BASE/blocks"
json_init() {
	local f
	for f in $JSON_FIELDS; do
		unset "JSON_$f"
	done
	JSON_ADDED=""
}
json_get_var() { eval "$1=\${JSON_$2:-}"; }
json_add_string() {
	eval "JSON_$1=\$2"
	JSON_ADDED="$JSON_ADDED$1=$2;"
}
logger() { echo "$*" >> "$LOGGED"; }
proto_notify_error() {
	json_init
	echo "$1 $2" >> "$ERRORS"
}
proto_block_restart() {
	json_init
	echo "$1" >> "$BLOCKS"
}
said() {
	[ -f "$1" ] || return 0
	tr '\n' ';' < "$1"
}

echo "server: '192.0.2.2:443'" > "$(hysteria_slot_yaml "$CFG" 2)"

# apply <link MRU> <1 for a bundle> <slot> <ipv6 option>
apply() {
	rm -f "$LOGGED" "$ERRORS" "$BLOCKS"
	json_init
	JSON_ipv6="$4"
	JSON_username=user
	JSON_password=pass
	hysteria_ipv6_apply "$CFG" "$1" "$2" "$3"
	APPLY_RC=$?
}

apply 1285 1 2 ""
chk "2a. too small: ipv6 is set to 0 in the configuration object" "$JSON_ADDED" "ipv6=0;"
chk "2a2. and the object still has it after the notification" "${JSON_ipv6-unset}" "0"
chk "2a3. with the credentials that ppp_generic_setup reads next" \
	"${JSON_username-unset}|${JSON_password-unset}" "user|pass"
chk "2b. netifd is given the error" "$(said "$ERRORS")" "$CFG IPV6_MTU_TOO_SMALL;"
chk "2c. and a restart is not blocked" "$(said "$BLOCKS")" ""
chk "2d. the function does not fail" "$APPLY_RC" "0"
chk "2e. one line is logged" "$(grep -c '' "$LOGGED")" "1"
line=$(said "$LOGGED")
has "2f. at daemon.err" "$line" "-t hysteria -p daemon.err $CFG: "
has "2g. with the link MRU" "$line" "the link MRU 1285 "
has "2h. the interface MTU it gives" "$line" "an interface MTU of 1279 "
has "2i. what IPv6 needs" "$line" "IPv6 needs 1280"
has "2j. as a link MRU" "$line" "a link MRU of 1286"
has "2k. the slot that stored the figure" "$line" "stored by slot 2"
has "2l. and its server" "$line" "server 192.0.2.2:443"
chk "2m. the state is left for the meta file" "$HYSTERIA_IPV6_STATE" "too_small"

apply 1279 0 "" ""
chk "2n. a single link at 1279: ipv6 is set to 0" "$JSON_ADDED" "ipv6=0;"
line=$(said "$LOGGED")
has "2o. with no slot the link MRU is the configured one" "$line" "The link MRU is configured"
lacks "2p. and no slot is named" "$line" "slot"
has "2q. the need of a single link is 1280" "$line" "a link MRU of 1280"
chk "2r. the error is the same" "$(said "$ERRORS")" "$CFG IPV6_MTU_TOO_SMALL;"
chk "2s. and no block" "$(said "$BLOCKS")" ""

# A slot whose server cannot be read is still named.
apply 1239 1 3 ""
line=$(said "$LOGGED")
has "2t. a slot with no server on record is named alone" "$line" "stored by slot 3;"
lacks "2u. with no empty server" "$line" "server ;"

for case_ in "1286 1" "1390 1" "1280 0" "1285 0" "1390 0"; do
	# shellcheck disable=SC2086
	apply $case_ "" ""
	chk "2v-$case_. large enough: nothing is added, said or reported" \
		"$JSON_ADDED$(said "$LOGGED")$(said "$ERRORS")$(said "$BLOCKS")" ""
	chk "2w-$case_. and the state is ok" "$HYSTERIA_IPV6_STATE" "ok"
done

apply 1239 1 2 0
chk "2x. turned off by the operator: nothing is added, said or reported" \
	"$JSON_ADDED$(said "$LOGGED")$(said "$ERRORS")$(said "$BLOCKS")" ""
chk "2y. and the state is off" "$HYSTERIA_IPV6_STATE" "off"

apply banana 1 "" ""
chk "2z. a link MRU that is not a number: nothing is added, said or reported" \
	"$JSON_ADDED$(said "$LOGGED")$(said "$ERRORS")$(said "$BLOCKS")" ""
chk "2aa. and there is no state" "$HYSTERIA_IPV6_STATE" ""
chk "2ab. the function still does not fail" "$APPLY_RC" "0"

# --- 3. the meta file ---------------------------------------------------------

# meta <link MRU> <configured> <1 for a bundle> <slot> <ipv6 option> [<file>]
meta() {
	apply "$1" "$3" "$4" "$5"
	HYSTERIA_LEARNED_SLOT="$4"
	hysteria_meta_mtu "$1" "$2" "$6" | tr '\n' ';'
}

chk "3a. large enough, the configured MRU in use" "$(meta 1390 1390 1 "" "")" \
	"mtu=1390;mtu_configured=1390;ipv6_mtu=ok;ipv6_need=1286;"
chk "3b. too small by the stored figure of a slot" "$(meta 1239 1390 1 2 "")" \
	"mtu=1239;mtu_configured=1390;mtu_slot=2;ipv6_mtu=too_small;ipv6_need=1286;"
chk "3c. too small as configured, on a single link" "$(meta 1270 1270 0 "" "")" \
	"mtu=1270;mtu_configured=1270;ipv6_mtu=too_small;ipv6_need=1280;"
chk "3d. turned off by the operator" "$(meta 1239 1390 0 1 0)" \
	"mtu=1239;mtu_configured=1390;mtu_slot=1;ipv6_mtu=off;ipv6_need=1280;"
chk "3e. a link MRU that is not a number has no IPv6 line" "$(meta banana banana 1 "" "")" \
	"mtu=banana;mtu_configured=banana;"
chk "3f. the operator's own client configuration is named" \
	"$(meta 1390 1390 0 "" "" /etc/hysteria/own.yaml)" \
	"mtu=1390;mtu_configured=1390;ipv6_mtu=ok;ipv6_need=1280;config_file=/etc/hysteria/own.yaml;"

# The link MRU in the file is the one given. Too small does not raise it.
for mru in 576 1239 1279 1285; do
	chk "3g-$mru. the link MRU is recorded as it is" \
		"$(meta "$mru" 1390 1 1 "" | sed 's/;.*//')" "mtu=$mru"
done

# The route pin setting is one line, with the value it is given.
chk "3h. the route pin line when the clients get a pin" "$(hysteria_meta_route_pin 1)" "route_pin=1"
chk "3i. and when the configuration turns it off" "$(hysteria_meta_route_pin 0)" "route_pin=0"

# --- 4. where the handler calls it --------------------------------------------

# line <fixed text>: the number of the first line of the handler that has it.
line() {
	grep -n -F -- "$1" "$FILES/hysteria.sh" | sed -n '1s/:.*//p'
}
before() {
	[ -n "$2" ] && [ -n "$3" ] && [ "$2" -lt "$3" ] && {
		echo "  ok   $1"
		return
	}
	echo "  FAIL $1: lines '$2' and '$3'"
	fail=1
}

L_YAML=$(line 'cfgfile=$(hysteria_slot_yaml "$config" 1)')
L_SWEEP=$(line 'hysteria_mtu_sweep "$config" "$mtu" "$slot_count" "$config_file"')
L_LEARN=$(line 'hysteria_learned_mru "$config" "$mtu" "$slot_count" "$config_file"')
L_APPLY=$(line 'hysteria_ipv6_apply "$config" "$link_mru" "$use_mp" "$HYSTERIA_LEARNED_SLOT"')
L_META=$(line 'hysteria_meta_mtu "$link_mru" "$mtu" "$config_file"')
L_PPP=$(line 'ppp_generic_setup "$config" "$@" pty "$pty_cmd"')
before "4a. the client configurations are written before the sweep" "$L_YAML" "$L_SWEEP"
before "4b. the sweep comes before the reader" "$L_SWEEP" "$L_LEARN"
before "4c. the IPv6 decision comes after the reader" "$L_LEARN" "$L_APPLY"
before "4d. the meta file is written after the decision" "$L_APPLY" "$L_META"
before "4e. and pppd is started after all of it" "$L_META" "$L_PPP"

# Teardown, run for real. The function is cut out of the handler by name and
# its paths under /var/run are pointed at the scratch directory. The stand-in of
# ppp_generic_teardown records the authfail option as the configuration object
# has it at that moment, which is what the real one reads.
teardown_text=$(sed -n '/^proto_hysteria_teardown() {/,/^}/p' "$FILES/hysteria.sh" |
	sed "s|/var/run/|$BASE/|g")
case "$teardown_text" in
*'proto_hysteria_teardown() {'*'ppp_generic_teardown "$@"'*) ;;
*) missing "proto_hysteria_teardown" "$FILES/hysteria.sh" ;;
esac
eval "$teardown_text"

ORDER="$BASE/order"
hysteria_links_stop() { echo "stop" >> "$ORDER"; }
hysteria_pins_sweep() { echo "sweep" >> "$ORDER"; }
hysteria_gate_file() { echo "$BASE/hysteria-$1.bundle"; }
hysteria_holder_err() { echo "$BASE/hysteria-$1.err"; }
ppp_generic_teardown() { echo "ppp authfail=${JSON_authfail-unset}" >> "$ORDER"; }

# teardown <reason the client left, empty for none>
teardown() {
	rm -f "$LOGGED" "$ERRORS" "$BLOCKS" "$ORDER"
	json_init
	JSON_authfail=1
	rm -f "$BASE/hysteria-$CFG.status"
	[ -z "$1" ] || echo "$1" > "$BASE/hysteria-$CFG.status"
	proto_hysteria_teardown "$CFG" "hy-$CFG"
}

{
	echo "ifname=hy-$CFG"
	echo "ipv6_mtu=too_small"
	echo "ipv6_need=1286"
} > "$(hysteria_meta_file "$CFG")"
teardown ""
chk "4f. teardown after a too-small bring-up sends no error of its own" "$(said "$ERRORS")" ""
chk "4g. and ppp_generic_teardown reads the authfail option of the interface" \
	"$(said "$ORDER")" "stop;ppp authfail=1;sweep;"
rm -f "$(hysteria_meta_file "$CFG")"

teardown "LNS_UNREACHABLE"
chk "4h. a reason the client left is given to netifd" "$(said "$ERRORS")" "$CFG LNS_UNREACHABLE;"
chk "4h2. and the configuration object is whole when ppp_generic_teardown reads it" \
	"$(said "$ORDER")" "stop;ppp authfail=1;sweep;"
chk "4h3. with no block of the restart" "$(said "$BLOCKS")" ""

teardown "AUTH_FAILED"
chk "4h4. a reason that a new dial cannot correct blocks the restart" \
	"$(said "$ERRORS")|$(said "$BLOCKS")" "$CFG AUTH_FAILED;|$CFG;"
chk "4h5. and the configuration object is whole after both notifications" \
	"$(said "$ORDER")" "stop;ppp authfail=1;sweep;"

chk "4i. the Multilink overhead is the named figure in the handler" \
	"$(grep -c -e '- 6))' "$FILES/hysteria.sh")" "0"
chk "4j. no blackhole route is added anywhere in the package" \
	"$(cat "$FILES"/hysteria* | grep -c -e 'route add blackhole' -e 'route add unreachable')" "0"

# --- 5. the launchers ---------------------------------------------------------

# The dialer: what a client started by it finds in its environment.
dial_text=$(sed -n '/^if HYSTERIA_PPP_MTU_KEY=\$(hysteria_mtu_key /,/^fi$/p' "$FILES/hysteria-ppp-dial")
case "$dial_text" in
*'export HYSTERIA_PPP_MTU HYSTERIA_PPP_MTU_KEY'*) ;;
*) missing "the learned-MTU block" "$FILES/hysteria-ppp-dial" ;;
esac
dial_env() {
	(
		CONFIG="$CFG"
		SLOT="$1"
		HYSTERIA_PPP_MTU=stale
		HYSTERIA_PPP_MTU_KEY=stale
		export HYSTERIA_PPP_MTU HYSTERIA_PPP_MTU_KEY
		eval "$dial_text"
		sh -c 'printf "%s|%s" "${HYSTERIA_PPP_MTU-unset}" "${HYSTERIA_PPP_MTU_KEY-unset}"'
	)
}

KEY2=$(hysteria_mtu_key "$(hysteria_slot_yaml "$CFG" 2)")
chk "5a. the dialer's client gets the record of its slot and the key of its YAML" \
	"$(dial_env 2)" "$BASE/hysteria-$CFG-2.mtu|$KEY2"
chk "5b. with no YAML to make a key from it gets neither" \
	"$(dial_env 5)" "unset|unset"

# The supervisor's options file.
link_text=$(sed -n \
	-e '/^ppp_quote() {/,/^}/p' \
	-e '/^write_options() {/,/^}/p' \
	"$FILES/hysteria-ppp-link")
case "$link_text" in
*'ppp_quote() {'*'write_options() {'*) ;;
*) missing "ppp_quote and write_options" "$FILES/hysteria-ppp-link" ;;
esac
eval "$link_text"

CONFIG="$CFG"
OPTSFILE="$BASE/member.pppd"
ERRFILE="$BASE/member.err"
PPPDLOG=/dev/null
HY_PPPD_OPTIONS=""
HY_BUNDLE="hysteria-$CFG"
HY_EPDISC="local:hysteria-$CFG"
HY_LINK_MRU=1390
HY_BUNDLE_MTU=1384
HY_LCP_FAILURE=""
HY_IFNAME="hy-$CFG"
HY_USER=user
HY_PASS=pass
HY_ROUTE_PIN=0

pty_line() { sed -n 's/^pty //p' "$OPTSFILE" 2>/dev/null; }

write_options 2
has "5c. a member's client gets the record of its slot" "$(pty_line)" \
	" HYSTERIA_PPP_MTU=$BASE/hysteria-$CFG-2.mtu HYSTERIA_PPP_MTU_KEY=$KEY2 HYSTERIA_PPP_BYTES="
write_options 5
lacks "5d. with no YAML to make a key from it gets no record" "$(pty_line)" "HYSTERIA_PPP_MTU="
lacks "5e. and no key" "$(pty_line)" "HYSTERIA_PPP_MTU_KEY="
has "5f. and the command is otherwise whole" "$(pty_line)" \
	" HYSTERIA_PPP_BYTES=/var/run/hysteria-$CFG-5.bytes /usr/bin/hysteria2-ppp client -c "

# The single-server command of the handler. hysteria_pty_mtu_env builds the part
# that names the record and the key, and the shell that pppd starts for the pty
# is "sh -c" here too: pty_key runs the text in one and reads the key that a
# client would find in its environment.
YAML2=$(hysteria_slot_yaml "$CFG" 2)
MTU2=$(hysteria_slot_mtu "$CFG" 2)
pty_env=$(hysteria_pty_mtu_env "$MTU2" "$YAML2")
pty_key() {
	sh -c "${1}env" | sed -n "s/^$2=//p"
}
chk "5g. the handler's text is the record and the command that makes the key" \
	"$pty_env" \
	"HYSTERIA_PPP_MTU='$MTU2' HYSTERIA_PPP_MTU_KEY=\"\$(md5sum 2>/dev/null < '$YAML2' | cut -c1-16)\" "
lacks "5h. and the key itself is not in it" "$pty_env" "$KEY2"
chk "5i. the pty shell gives the client the key of its YAML" \
	"$(pty_key "$pty_env" HYSTERIA_PPP_MTU_KEY)" "$KEY2"
chk "5j. and the record of its slot" "$(pty_key "$pty_env" HYSTERIA_PPP_MTU)" "$MTU2"
chk "5k. with no YAML to make a key from the text is empty" \
	"$(hysteria_pty_mtu_env "$MTU2" "$(hysteria_slot_yaml "$CFG" 5)")" ""

SPACED="$BASE/own config.yaml"
echo "server: '192.0.2.9:443'" > "$SPACED"
pty_env=$(hysteria_pty_mtu_env "$MTU2" "$SPACED")
chk "5l. a configuration path with a space gives the key of that file" \
	"$(pty_key "$pty_env" HYSTERIA_PPP_MTU_KEY)" "$(hysteria_mtu_key "$SPACED")"

exit $fail
