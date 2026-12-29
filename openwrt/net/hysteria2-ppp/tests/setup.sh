#!/bin/sh
# Runs the set-up function of the protocol handler, proto_hysteria_setup in
# files/hysteria.sh, from its first line to its call of ppp_generic_setup.
#
#   sh openwrt/net/hysteria2-ppp/tests/setup.sh
#
# Runs anywhere with a POSIX shell, and like the other suites it is worth
# running under more than one:
#
#   for sh in dash bash busybox\ sh; do $sh tests/setup.sh; done
#
# The handler is sourced whole, and every function of it that runs is the
# shipped one. The file names its programs and its run directory by absolute
# paths (/usr/sbin/pppd, /usr/bin/hysteria2-ppp, /usr/libexec, /var/run), and
# its first lines end the script when the programs are not there, so the suite
# sources a copy in which those four paths name a scratch directory. Nothing
# else of the text is changed. hysteria-ppp-common is installed into that
# directory under its installed name, with the same change of /var/run.
#
# What a router gives the handler is replaced by stand-ins:
#
#   the configuration object   json_init, json_add_string, json_get_var,
#                              json_get_vars and json_for_each_item keep it in
#                              shell variables, as jshn does
#   netifd                     proto_notify_error, proto_block_restart and
#                              proto_set_available record what they are given.
#                              Each one starts with json_init, as the real one
#                              does, so it clears the configuration object of
#                              the shell that calls it
#   UCI                        config_load and config_get
#   the dial gate              hysteria_dialgate_ensure_sweeper and
#                              hysteria_dialgate_wait
#   programs                   pppd, the client, the supervisor, logger
#   ppp.sh                     ppp_generic_setup records its words and what the
#                              configuration object holds at that moment
#
#   Section 1  the stand-ins clear the configuration object as netifd does.
#   Section 2  one server: the words for pppd, the pty command, the client
#              configuration, the meta file, and the configuration object that
#              ppp_generic_setup reads.
#   Section 3  a link MRU too small for IPv6.
#   Section 4  the route pin setting.
#   Section 5  a client configuration of the operator, with a space in its
#              path.
#   Section 6  the dial gate wait: where it runs, and what it leaves of the
#              configuration object.
#   Section 7  a bundle of two servers.
#   Section 8  configurations that set-up refuses.

SELF_DIR=$(dirname "$0")
FILES="$SELF_DIR/../files"

BASE=$(mktemp -d) || exit 1
DONE=0
# A handler that ended the script would end the suite with the status of that
# exit, so the trap turns an end before the last case into a failure.
trap 'rc=$?; rm -rf "$BASE"; [ "$DONE" = 1 ] || { echo "  FAIL the suite ended before its last case"; rc=1; }; exit $rc' EXIT

BIN="$BASE/bin"
RUN="$BASE/run"
OUT="$BASE/out"
mkdir -p "$BIN" "$RUN" "$OUT"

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

# --- the programs --------------------------------------------------------------

# pppd, for the one question the handler asks of it: its option table. It has
# the multilink option unless the file pppd.plain is beside it.
cat > "$BIN/pppd" <<'EOF'
#!/bin/sh
echo "General Options:" >&2
[ -f "$0.plain" ] || echo "    multilink              Enable multilink operation" >&2
echo "    mru <n>                Set MRU" >&2
exit 0
EOF

# The client and the supervisor. Each one writes what it was started with into
# a file beside itself: the client the variables of its environment that the
# handler sets and its arguments, the supervisor one line of arguments.
cat > "$BIN/hysteria2-ppp" <<'EOF'
#!/bin/sh
if [ "$1" = "derive-psk" ]; then
	cred=$(cat)
	printf '%s\n' "$cred" >> "$0.derive_seen"
	if [ -f "$0.derive_out" ]; then
		cat "$0.derive_out"
		exit 0
	fi
	exit 1
fi
if [ "$1" = "-c" ] && [ "$3" = "resolve-servers" ]; then
	echo "$*" > "$0.resolve_args"
	[ -f "$0.resolve_out" ] && cat "$0.resolve_out"
	if [ -f "$0.resolve_rc" ]; then
		read -r rc < "$0.resolve_rc"
		exit "${rc:-1}"
	fi
	exit 0
fi
{
	echo "gogc=${GOGC-unset}"
	echo "gomemlimit=${GOMEMLIMIT-unset}"
	echo "status=${HYSTERIA_PPP_STATUS-unset}"
	echo "state=${HYSTERIA_PPP_STATE-unset}"
	echo "mtu=${HYSTERIA_PPP_MTU-unset}"
	echo "key=${HYSTERIA_PPP_MTU_KEY-unset}"
	echo "bytes=${HYSTERIA_PPP_BYTES-unset}"
	echo "route=${HYSTERIA_PPP_ROUTE-unset}"
	echo "args=$*"
} > "$0.seen"
echo "a line on stderr" >&2
EOF
cat > "$BIN/hysteria2-ppp-link" <<'EOF'
#!/bin/sh
echo "$*" >> "$0.seen"
EOF
chmod +x "$BIN/pppd" "$BIN/hysteria2-ppp" "$BIN/hysteria2-ppp-link"

# The key of a client configuration is made with md5sum, which a router always
# has. The pty command runs it in a shell of its own, so a machine that lacks
# the command gets a program of that name, and not a function, that gives a
# digest of the same kind.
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

# --- the stand-ins of the router ------------------------------------------------

LOGGED="$OUT/logged"
ERRORS="$OUT/errors"
BLOCKS="$OUT/blocks"
ORDER="$OUT/order"
WORDS="$OUT/words"
STATE="$OUT/state"
CALLS="$OUT/calls"

# The configuration object. JSON_<name> holds a field and JSON_KEYS lists the
# names in the order in which they were added. json_init removes every field
# from the shell that calls it.
JSON_KEYS=""
json_init() {
	local k

	for k in $JSON_KEYS; do
		unset "JSON_$k"
	done
	JSON_KEYS=""
}
json_add_string() {
	case " $JSON_KEYS " in
	*" $1 "*) ;;
	*) JSON_KEYS="$JSON_KEYS $1" ;;
	esac
	eval "JSON_$1=\$2"
}
json_get_var() {
	eval "$1=\${JSON_$2:-\$3}"
	eval "[ -n \"\${JSON_$2+x}\${3+x}\" ]"
}
json_get_vars() {
	local _var

	while [ "$#" -gt 0 ]; do
		_var="$1"
		shift
		if [ "$_var" != "${_var#*:}" ]; then
			json_get_var "${_var%%:*}" "${_var%%:*}" "${_var#*:}"
		else
			json_get_var "$_var" "$_var"
		fi
	done
}

# An array field is one element on each line of its variable. A field that is
# not there gives one call with an empty value, as jshn does for a name that is
# not an array.
json_for_each_item() {
	local _fn="$1" _key="$2" _item _n=1 _list

	eval "[ -n \"\${JSON_$_key+x}\" ]" || {
		"$_fn" "" ""
		return 0
	}
	eval "_list=\$JSON_$_key"
	while IFS= read -r _item; do
		"$_fn" "$_item" "$_n"
		_n=$((_n + 1))
	done <<EOF
$_list
EOF
}

proto_notify_error() {
	json_init
	echo "$1 $2" >> "$ERRORS"
}
proto_block_restart() {
	json_init
	echo "$1" >> "$BLOCKS"
}
proto_set_available() {
	json_init
	echo "available $1 $2" >> "$ORDER"
}

logger() { echo "$*" >> "$LOGGED"; }

# UCI, for the options that the handler reads with config_get: CONFIG_<section>_
# <option> holds a value, and UCI_READABLE=0 is a configuration that cannot be
# loaded.
UCI_READABLE=1
config_load() { [ "$UCI_READABLE" = 1 ]; }
config_get() {
	case "$3" in
	"") eval "echo \"\${CONFIG_${1}_${2}:-\${4}}\"" ;;
	*) eval "$1=\${CONFIG_${2}_${3}:-\${4}}" ;;
	esac
}

# The dial gate. The wait notifies CONNECTIVITY_WAIT in the way that
# WAIT_NOTIFY names: "subshell" is the form of the shipped wait, "direct" is a
# notification in the shell of the handler, and "none" is a wait that ends at
# once. It records whether the state file of slot 1 from the run before is
# still there, which hysteria_links_stop removes. The two are defined by a
# function, because one case removes them and the cases after it need them
# again.
WAIT_NOTIFY=none
gate_stand_ins() {
	hysteria_dialgate_ensure_sweeper() { echo "sweeper" >> "$ORDER"; }
	hysteria_dialgate_wait() {
		if [ -f "$RUN/hysteria-$1-1.state" ]; then
			echo "wait with the files of the run before" >> "$ORDER"
		else
			echo "wait after the files of the run before were removed" >> "$ORDER"
		fi
		case "$WAIT_NOTIFY" in
		subshell) ( proto_notify_error "$1" CONNECTIVITY_WAIT ) ;;
		direct) proto_notify_error "$1" CONNECTIVITY_WAIT ;;
		esac
		return 0
	}
}
gate_stand_ins

# ppp.sh. The words are one on each line, and the configuration object is one
# line for each field that the calling shell still has.
ppp_generic_setup() {
	local k

	echo called >> "$CALLS"
	printf '%s\n' "$@" > "$WORDS"
	for k in $JSON_KEYS; do
		eval "printf '%s=%s\n' \"\$k\" \"\$JSON_$k\""
	done > "$STATE"
}
ppp_generic_teardown() { :; }

# --- the handler ---------------------------------------------------------------

sed -e "s|/var/run|$RUN|g" "$FILES/hysteria-ppp-common" > "$BIN/hysteria2-ppp-common"
sed -e "s|/usr/sbin/pppd|$BIN/pppd|g" \
	-e "s|/usr/bin/hysteria2-ppp|$BIN/hysteria2-ppp|g" \
	-e "s|/usr/libexec/|$BIN/|g" \
	-e "s|/var/run/|$RUN/|g" \
	"$FILES/hysteria.sh" > "$BASE/hysteria.sh"

chk "0a. the copy of the handler names no program or run directory of the machine" \
	"$(grep -c -e '/usr/sbin/pppd' -e '/usr/bin/hysteria2-ppp' -e '/usr/libexec/' -e '/var/run/' "$BASE/hysteria.sh")" "0"

unset NOT_INCLUDED
INCLUDE_ONLY=1
# shellcheck disable=SC1090,SC1091
. "$BASE/hysteria.sh"

chk "0b. the handler is loaded" \
	"$(command -v proto_hysteria_setup >/dev/null 2>&1 && echo yes || echo no)" "yes"
chk "0c. and it dropped the variable that only the suites set" \
	"${HYSTERIA_TEST_RUN_DIR-unset}" "unset"

# The interface as netifd gives it to the handler: every option of a
# configured interface, in the configuration object.
seed_config() {
	json_init
	json_add_string proto hysteria
	json_add_string server '192.0.2.10:443'
	json_add_string auth 'token-1'
	json_add_string sni 'vpn.example.net'
	json_add_string username 'user@example.net'
	json_add_string password 'pass word'
	json_add_string keepalive '5 10'
	json_add_string pppd_options 'debug'
	json_add_string authfail 1
	json_add_string peerdns 0
	json_add_string metric 10
}
SEEDED="proto=hysteria;server=192.0.2.10:443;auth=token-1;sni=vpn.example.net;username=user@example.net;password=pass word;keepalive=5 10;pppd_options=debug;authfail=1;peerdns=0;metric=10;"

# A router with nothing of this interface in its run directory and no option
# in UCI.
fresh() {
	rm -rf "$RUN"
	mkdir -p "$RUN"
	rm -f "$BIN"/*.seen "$BIN/pppd.plain" "$BIN/hysteria2-ppp.resolve_args" \
		"$BIN/hysteria2-ppp.resolve_out" "$BIN/hysteria2-ppp.resolve_rc"
	unset CONFIG_wan_nohostroute CONFIG_wan_dns_discovery CONFIG_wan_dns_server \
		CONFIG_wan_port_hop_enabled CONFIG_wan_port_hop_range \
		CONFIG_wan_bandwidth_up CONFIG_wan_bandwidth_down
	HYSTERIA_NO_RESOLVE_SLEEP=1
	UCI_READABLE=1
	WAIT_NOTIFY=none
	seed_config
}

# The set-up function, called as netifd calls it. The supervisors of a bundle
# are children of this shell, so they are waited for.
SETUP_RC=""
run_setup() {
	rm -f "$LOGGED" "$ERRORS" "$BLOCKS" "$ORDER" "$WORDS" "$STATE" "$CALLS"
	proto_hysteria_setup "$CFG" "hy-$CFG"
	SETUP_RC=$?
	wait
}

said() {
	[ -f "$1" ] || return 0
	tr '\n' ';' < "$1"
}
count() {
	[ -f "$1" ] || {
		echo 0
		return 0
	}
	grep -c '' "$1"
}
# The words that ppp_generic_setup got before "pty", and the pty command.
pppd_words() { sed -e '/^pty$/,$d' "$WORDS" 2>/dev/null | tr '\n' ' '; }
pty_word() { sed -n -e '/^pty$/{n;p;}' "$WORDS" 2>/dev/null; }
# The pty command, run by a shell as pppd runs it, and one line of what the
# client found.
run_pty() {
	rm -f "$BIN/hysteria2-ppp.seen"
	sh -c "$(pty_word)"
}
client_saw() { sed -n "s/^$1=//p" "$BIN/hysteria2-ppp.seen" 2>/dev/null; }
meta_line() { sed -n "s/^$1=//p" "$RUN/hysteria-$CFG.meta" 2>/dev/null; }

# --- 1. the stand-ins clear the configuration object ---------------------------

seed_config
chk "1a. a seeded interface has its options" "$JSON_username|$JSON_password" \
	"user@example.net|pass word"
( proto_notify_error "$CFG" PROBE )
chk "1b. a notification in a subshell leaves them" "${JSON_username-unset}" "user@example.net"
proto_notify_error "$CFG" PROBE
chk "1c. a notification in the same shell clears them" "${JSON_username-unset}" "unset"
seed_config
proto_block_restart "$CFG"
chk "1d. so does a block of the restart" "${JSON_password-unset}" "unset"
seed_config
proto_set_available "$CFG" 0
chk "1e. and a change of the available flag" "${JSON_server-unset}" "unset"

# --- 2. one server -------------------------------------------------------------

fresh
run_setup
chk "2a. set-up succeeds" "$SETUP_RC" "0"
chk "2b. ppp_generic_setup is called one time" "$(count "$CALLS")" "1"
chk "2c. with the interface, then mtu and mru at the link MRU" "$(pppd_words)" \
	"$CFG mtu 1390 mru 1390 "
chk "2d. the pty command is the last word" "$(sed -n '$p' "$WORDS")" "$(pty_word)"
chk "2e. and it is this command" "$(pty_word)" \
	"GOGC='20' GOMEMLIMIT='12MiB' HYSTERIA_PPP_STATUS='$RUN/hysteria-$CFG.status' HYSTERIA_PPP_STATE='$RUN/hysteria-$CFG-1.client' HYSTERIA_PPP_MTU='$RUN/hysteria-$CFG-1.mtu' HYSTERIA_PPP_MTU_KEY=\"\$(md5sum 2>/dev/null < '$RUN/hysteria-$CFG-1.yaml' | cut -c1-16)\" HYSTERIA_PPP_BYTES='$RUN/hysteria-$CFG-1.bytes' HYSTERIA_PPP_ROUTE='$RUN/hysteria-$CFG-1.pins' $BIN/hysteria2-ppp client -c '$RUN/hysteria-$CFG-1.yaml' 2>>'$RUN/hysteria-$CFG.err'"
chk "2f. the user name, the password and every other option are still readable when ppp_generic_setup starts, with the two that set-up adds" \
	"$(said "$STATE")" "${SEEDED}pppname=hy-$CFG;norelease=1;"
chk "2g. no error is given to netifd" "$(said "$ERRORS")" ""
chk "2h. and no restart is blocked" "$(said "$BLOCKS")" ""
chk "2i. the client configuration of slot 1" "$(said "$RUN/hysteria-$CFG-1.yaml")" \
	"server: '192.0.2.10:443';auth: 'token-1';tls:;  sni: 'vpn.example.net';ppp:;  mode: nospawn;  dataStreams: 0;  mtu: 1390;"
chk "2j. the meta file" "$(said "$RUN/hysteria-$CFG.meta")" \
	"ifname=hy-$CFG;multilink=0;slots=1;mtu=1390;mtu_configured=1390;ipv6_mtu=ok;ipv6_need=1280;route_pin=1;servers_ignored=0;"
chk "2k. file name expansion is on again after set-up" \
	"$(case $- in *f*) echo off ;; *) echo on ;; esac)" "on"

# The pty command, run by a shell as pppd runs it.
KEY1=$(hysteria_mtu_key "$RUN/hysteria-$CFG-1.yaml")
chk "2l. the configuration has a key of 16 characters" "${#KEY1}" "16"
lacks "2m. which is not in the pty command" "$(pty_word)" "$KEY1"
run_pty
chk "2n. the client gets that key" "$(client_saw key)" "$KEY1"
chk "2o. the record of its slot" "$(client_saw mtu)" "$RUN/hysteria-$CFG-1.mtu"
chk "2p. the ledger of its route pin" "$(client_saw route)" "$RUN/hysteria-$CFG-1.pins"
chk "2q. and its configuration" "$(client_saw args)" "client -c $RUN/hysteria-$CFG-1.yaml"
chk "2r. what the client writes to stderr goes to the file that teardown reads" \
	"$(said "$RUN/hysteria-$CFG.err")" "a line on stderr;"

# An interface with no user name and no password of its own has none after
# set-up either: nothing is put in their place.
fresh
json_init
json_add_string server '192.0.2.10:443'
run_setup
chk "2s. an interface with a server only keeps that one option" "$(said "$STATE")" \
	"server=192.0.2.10:443;pppname=hy-$CFG;norelease=1;"

# --- 3. a link MRU too small for IPv6 ------------------------------------------

fresh
json_add_string mtu 1270
run_setup
chk "3a. set-up succeeds" "$SETUP_RC" "0"
chk "3b. noipv6 is the last word for pppd before the pty command" "$(pppd_words)" \
	"$CFG mtu 1270 mru 1270 noipv6 "
chk "3c. IPV6_MTU_TOO_SMALL is given to netifd one time" "$(said "$ERRORS")" \
	"$CFG IPV6_MTU_TOO_SMALL;"
chk "3d. the restart is not blocked" "$(said "$BLOCKS")" ""
chk "3e. the configuration is still readable, with ipv6 0 for ppp.sh" \
	"$(said "$STATE")" "${SEEDED}mtu=1270;ipv6=0;pppname=hy-$CFG;norelease=1;"
chk "3f. the meta file has the state" "$(meta_line ipv6_mtu)|$(meta_line ipv6_need)" \
	"too_small|1280"
chk "3g. one line is logged for it" "$(grep -c 'IPv6 is off for this bring-up' "$LOGGED")" "1"

fresh
json_add_string mtu 1280
run_setup
chk "3h. at 1280 a single link has no noipv6" "$(pppd_words)" "$CFG mtu 1280 mru 1280 "
chk "3i. and no error" "$(said "$ERRORS")" ""

# IPv6 that the operator turned off is the affair of ppp.sh: no word and no
# error from this handler.
fresh
json_add_string mtu 1270
json_add_string ipv6 0
run_setup
chk "3j. option ipv6 0 at a small MRU: no noipv6 from the handler" "$(pppd_words)" \
	"$CFG mtu 1270 mru 1270 "
chk "3k. and no error" "$(said "$ERRORS")" ""
chk "3l. the meta file says off" "$(meta_line ipv6_mtu)" "off"

# --- 4. the route pin setting ---------------------------------------------------

fresh
CONFIG_wan_nohostroute=1
run_setup
chk "4a. option nohostroute 1: the meta file has route_pin=0" "$(meta_line route_pin)" "0"
lacks "4b. and the pty command has no HYSTERIA_PPP_ROUTE" "$(pty_word)" "HYSTERIA_PPP_ROUTE"
run_pty
chk "4c. so the client gets no ledger" "$(client_saw route)" "unset"
chk "4d. the configuration object is whole after the read of UCI" "$(said "$STATE")" \
	"${SEEDED}pppname=hy-$CFG;norelease=1;"

for v in yes on true; do
	fresh
	eval "CONFIG_wan_nohostroute=$v"
	run_setup
	chk "4e-$v. '$v' turns the pin off too" "$(meta_line route_pin)" "0"
done

fresh
run_setup
chk "4f. without the option: route_pin=1" "$(meta_line route_pin)" "1"
has "4g. and the pty command has the ledger of slot 1" "$(pty_word)" \
	" HYSTERIA_PPP_ROUTE='$RUN/hysteria-$CFG-1.pins' "

fresh
CONFIG_wan_nohostroute=0
run_setup
chk "4h. option nohostroute 0: route_pin=1" "$(meta_line route_pin)" "1"

fresh
CONFIG_wan_nohostroute=1
UCI_READABLE=0
run_setup
chk "4i. a configuration that cannot be loaded leaves the pin on" "$(meta_line route_pin)" "1"
has "4j. and the client gets its ledger" "$(pty_word)" "HYSTERIA_PPP_ROUTE="

# --- 5. a client configuration of the operator ----------------------------------

OWN="$BASE/own config.yaml"
printf '%s\n' "server: '192.0.2.9:443'" "auth: 'own-token'" > "$OWN"
fresh
json_add_string config_file "$OWN"
run_setup
chk "5a. set-up succeeds" "$SETUP_RC" "0"
has "5b. the pty command names the file in quotes" "$(pty_word)" " client -c '$OWN' "
KEY_OWN=$(hysteria_mtu_key "$OWN")
chk "5c. the file has a key of 16 characters" "${#KEY_OWN}" "16"
run_pty
chk "5d. the key expression of the pty command gives the key of that file" \
	"$(client_saw key)" "$KEY_OWN"
chk "5e. and the client is given the path as one argument" "$(client_saw args)" \
	"client -c $OWN"
chk "5f. the meta file names the file for the status reader" \
	"$(meta_line config_file)" "$OWN"
chk "5g. no client configuration is written for the slot" \
	"$([ -e "$RUN/hysteria-$CFG-1.yaml" ] && echo written || echo none)" "none"

# --- 6. the dial gate wait ------------------------------------------------------

# The files of the run before are those that hysteria_links_stop removes. The
# wait must find them: set-up stops nothing before the gate lets it dial.
fresh
: > "$RUN/hysteria-$CFG-1.state"
: > "$RUN/hysteria-$CFG.meta"
echo "AUTH_FAILED" > "$RUN/hysteria-$CFG.status"
WAIT_NOTIFY=subshell
run_setup
chk "6a. the sweeper is asked for, then the wait runs, before hysteria_links_stop" \
	"$(said "$ORDER")" "sweeper;wait with the files of the run before;"
chk "6b. hysteria_links_stop runs after the wait" \
	"$([ -e "$RUN/hysteria-$CFG-1.state" ] && echo present || echo removed)" "removed"
chk "6c. the wait gave netifd CONNECTIVITY_WAIT" "$(said "$ERRORS")" \
	"$CFG CONNECTIVITY_WAIT;"
chk "6d. and the configuration is still readable after it" "$(said "$STATE")" \
	"${SEEDED}pppname=hy-$CFG;norelease=1;"
chk "6e. set-up went on to pppd" "$(pppd_words)" "$CFG mtu 1390 mru 1390 "
chk "6f. the status file of the run before is gone" \
	"$([ -e "$RUN/hysteria-$CFG.status" ] && echo present || echo removed)" "removed"
chk "6g. the shipped wait notifies in a subshell, as this stand-in does" \
	"$(grep -c '^[[:space:]]*( proto_notify_error "$config" CONNECTIVITY_WAIT )$' "$FILES/hysteria-ppp-dialgatelib")" "1"

# The same run with a notification in the shell of the handler. Nothing of the
# interface is left for ppp_generic_setup, which is what the subshell prevents.
fresh
WAIT_NOTIFY=direct
run_setup
chk "6h. a notification in the shell of the handler leaves no option of the interface" \
	"$(said "$STATE")" "pppname=hy-$CFG;norelease=1;"

# A gate library that cannot be read is no gate, and the interface dials.
fresh
unset -f hysteria_dialgate_wait hysteria_dialgate_ensure_sweeper
run_setup
chk "6i. with no gate library set-up still reaches pppd" "$(count "$CALLS")" "1"
chk "6j. and nothing waited" "$(said "$ORDER")" ""
gate_stand_ins

# --- 7. a bundle of two servers --------------------------------------------------

fresh
json_add_string extra_server '198.51.100.20:443'
WAIT_NOTIFY=subshell
run_setup
chk "7a. set-up succeeds" "$SETUP_RC" "0"
chk "7b. the words for pppd are the MRU and the options file" "$(pppd_words)" \
	"$CFG mru 1390 file $RUN/hysteria-$CFG.pppd "
chk "7c. the pty command is the dialer with the pin setting and the slot count" \
	"$(pty_word)" "HY_ROUTE_PIN='1' $BIN/hysteria2-ppp-dial '$CFG' '2'"
chk "7d. the configuration is readable, with adaptive echo off" "$(said "$STATE")" \
	"${SEEDED}extra_server=198.51.100.20:443;pppname=hy-$CFG;norelease=1;keepalive_adaptive=0;"
chk "7e. one supervisor for each server" "$(sort "$BIN/hysteria2-ppp-link.seen" | tr '\n' ';')" \
	"$CFG 1 2;$CFG 2 2;"
chk "7f. each with its pid on record" \
	"$([ -s "$RUN/hysteria-$CFG-sup1.pid" ] && [ -s "$RUN/hysteria-$CFG-sup2.pid" ] && echo both)" "both"
chk "7g. one client configuration for each server" \
	"$(sed -n 1p "$RUN/hysteria-$CFG-1.yaml");$(sed -n 1p "$RUN/hysteria-$CFG-2.yaml")" \
	"server: '192.0.2.10:443';server: '198.51.100.20:443'"
chk "7h. the meta file of a bundle" \
	"$(sed -e '/^endpoint=/d' "$RUN/hysteria-$CFG.meta" | tr '\n' ';')" \
	"ifname=hy-$CFG;multilink=1;slots=2;mtu=1390;mtu_configured=1390;ipv6_mtu=ok;ipv6_need=1286;route_pin=1;bundle_mtu=1384;bundle=hysteria-$CFG;"
chk "7i. the options file has the bundle MTU and the MRRU" \
	"$(sed -n -e '/^mtu /p' -e '/^mrru /p' "$RUN/hysteria-$CFG.pppd" | tr '\n' ';')" \
	"mtu 1384;mrru 1390;"
chk "7j. the members get the same pin setting, the link MRU and the password as it is" \
	"$(sed -n -e '/^HY_ROUTE_PIN=/p' -e '/^HY_LINK_MRU=/p' -e '/^HY_PASS=/p' "$RUN/hysteria-$CFG.link" | tr '\n' ';')" \
	"HY_LINK_MRU='1390';HY_PASS='pass word';HY_ROUTE_PIN='1';"
chk "7k. the echo interval and failure count come from the keepalive option" \
	"$(sed -n -e '/^HY_LCP_INTERVAL=/p' -e '/^HY_LCP_FAILURE=/p' "$RUN/hysteria-$CFG.link" | tr '\n' ';')" \
	"HY_LCP_INTERVAL='10';HY_LCP_FAILURE='5';"

fresh
json_add_string extra_server '198.51.100.20:443'
CONFIG_wan_nohostroute=1
run_setup
chk "7l. option nohostroute on a bundle: the dialer, the members and the meta file agree" \
	"$(pty_word | cut -d' ' -f1);$(sed -n '/^HY_ROUTE_PIN=/p' "$RUN/hysteria-$CFG.link");route_pin=$(meta_line route_pin)" \
	"HY_ROUTE_PIN='0';HY_ROUTE_PIN='0';route_pin=0"

# A bundle needs a link MRU of 1286 for IPv6.
fresh
json_add_string extra_server '198.51.100.20:443'
json_add_string mtu 1285
run_setup
chk "7m. a bundle at 1285: noipv6 after the options file" "$(pppd_words)" \
	"$CFG mru 1285 file $RUN/hysteria-$CFG.pppd noipv6 "
chk "7n. IPV6_MTU_TOO_SMALL one time" "$(said "$ERRORS")" "$CFG IPV6_MTU_TOO_SMALL;"
chk "7o. and the configuration is still readable" "$(said "$STATE")" \
	"${SEEDED}extra_server=198.51.100.20:443;mtu=1285;ipv6=0;pppname=hy-$CFG;norelease=1;keepalive_adaptive=0;"

# --- 8. configurations that set-up refuses ---------------------------------------

# Each one is refused before the wait at the dial gate: an interface that
# cannot dial whatever the WAN does says so at once.
fresh
json_init
json_add_string username 'user@example.net'
: > "$RUN/hysteria-$CFG-1.state"
run_setup
chk "8a. no server: set-up fails" "$SETUP_RC" "1"
chk "8b. with MISSING_SERVER and a block of the restart" \
	"$(said "$ERRORS")|$(said "$BLOCKS")" "$CFG MISSING_SERVER;|$CFG;"
chk "8c. pppd is not started" "$(count "$CALLS")" "0"
chk "8d. nothing waited at the gate" "$(said "$ORDER")" ""
chk "8e. and nothing of the run before was stopped" \
	"$([ -e "$RUN/hysteria-$CFG-1.state" ] && echo present || echo removed)" "present"

fresh
json_add_string extra_server '198.51.100.20:443'
: > "$BIN/pppd.plain"
run_setup
chk "8f. a bundle on a pppd without multilink: MLPPP_UNSUPPORTED and a block" \
	"$SETUP_RC|$(said "$ERRORS")|$(said "$BLOCKS")" "1|$CFG MLPPP_UNSUPPORTED;|$CFG;"
chk "8g. pppd is not started and no supervisor either" \
	"$(count "$CALLS")|$(count "$BIN/hysteria2-ppp-link.seen")" "0|0"

fresh
json_add_string config_file "$BASE/no such file.yaml"
run_setup
chk "8h. a client configuration that is not there: CONFIG_FILE_MISSING and a block" \
	"$SETUP_RC|$(said "$ERRORS")|$(said "$BLOCKS")" "1|$CFG CONFIG_FILE_MISSING;|$CFG;"

fresh
json_add_string obfs_type salamander
run_setup
chk "8i. obfuscation with no password: its own error and a block" \
	"$SETUP_RC|$(said "$ERRORS")|$(said "$BLOCKS")" "1|$CFG OBFS_PASSWORD_MISSING;|$CFG;"
chk "8j. and nothing waited at the gate" "$(said "$ORDER")" ""

# --- 9. uniform port hopping & hop_interval range -------------------------------

fresh
json_add_string server '192.0.2.10:443'
json_add_string extra_server '2001:db8::1
edge.example.net:8443'
json_add_string port_hop_enabled '1'
json_add_string port_hop_range '20000-50000'
json_add_string hop_interval '10s-30s'
run_setup
chk "9a. uniform port hopping setup succeeds" "$SETUP_RC" "0"
chk "9b. replaces port uniformly across IPv4, IPv6 and hostname slots" \
	"$(sed -n 1p "$RUN/hysteria-$CFG-1.yaml");$(sed -n 1p "$RUN/hysteria-$CFG-2.yaml");$(sed -n 1p "$RUN/hysteria-$CFG-3.yaml")" \
	"server: '192.0.2.10:20000-50000';server: '[2001:db8::1]:20000-50000';server: 'edge.example.net:20000-50000'"
has "9c. range hop_interval writes minHopInterval and maxHopInterval" \
	"$(said "$RUN/hysteria-$CFG-1.yaml")" "  udp:;    minHopInterval: '10s';    maxHopInterval: '30s';"

# --- 10. DNS service discovery & DNS server override ----------------------------

fresh
json_init
json_add_string proto hysteria
json_add_string server 'pool.example.net'
json_add_string auth 'token-1'
json_add_string username 'user@example.net'
json_add_string password 'pass word'
json_add_string dns_discovery '1'
json_add_string dns_server 'https://1.1.1.1/dns-query'
json_add_string port_hop_enabled '1'
json_add_string port_hop_range '20000-50000'
printf '198.51.100.10:20000-50000\tpool.example.net\n[2001:db8::10]:20000-50000\tpool.example.net\n198.51.100.11:20000-50000\tpool.example.net\n' > "$BIN/hysteria2-ppp.resolve_out"
run_setup
chk "10a. DNS service discovery expands one domain into a 3-slot bundle" \
	"$SETUP_RC|$(meta_line multilink)|$(meta_line slots)" "0|1|3"
has "10b. resolve-servers receives --dns-server and --port-hop" \
	"$(cat "$BIN/hysteria2-ppp.resolve_args")" \
	"resolve-servers --max 16 --probe --dns-server https://1.1.1.1/dns-query --port-hop 20000-50000 -- pool.example.net"
chk "10c. temporary resolve config is removed after resolution" \
	"$([ -e "$RUN/hysteria-$CFG-resolve.yaml" ] && echo leaked || echo clean)" "clean"
has "10d. discovered slot inherits origin domain as default TLS SNI and records origin comment" \
	"$(said "$RUN/hysteria-$CFG-1.yaml")" \
	"server: '198.51.100.10:20000-50000';auth: 'token-1';tls:;  sni: 'pool.example.net';"
has "10e. origin comment is recorded at the end of the slot YAML" \
	"$(said "$RUN/hysteria-$CFG-1.yaml")" "# origin: pool.example.net;"

# Transient DNS failure notifies DNS_RESOLVE_FAILED without blocking restart when no cache exists.
fresh
json_add_string dns_discovery '1'
echo "1" > "$BIN/hysteria2-ppp.resolve_rc"
run_setup
chk "10f. DNS resolution failure with no cache reports DNS_RESOLVE_FAILED without blocking restart" \
	"$SETUP_RC|$(said "$ERRORS")|$(said "$BLOCKS")" "1|$CFG DNS_RESOLVE_FAILED;|"

# Cached fallback on subsequent DNS failure preserves previously discovered servers.
fresh
json_init
json_add_string proto hysteria
json_add_string server 'pool.example.net'
json_add_string auth 'token-1'
json_add_string username 'user@example.net'
json_add_string password 'pass word'
json_add_string dns_discovery '1'
json_add_string port_hop_enabled '1'
json_add_string port_hop_range '20000-50000'
printf '198.51.100.10:20000-50000\tpool.example.net\n198.51.100.11:20000-50000\tpool.example.net\n' > "$BIN/hysteria2-ppp.resolve_out"
run_setup
chk "10g. initial DNS discovery succeeds and writes discovery spec + template" \
	"$SETUP_RC|$([ -f "$RUN/hysteria-$CFG.resolved" ] && echo ok)|$([ -f "$RUN/hysteria-$CFG.discovery" ] && echo ok)|$([ -f "$RUN/hysteria-$CFG.template.yaml" ] && echo ok)" \
	"0|ok|ok|ok"

# Simulate teardown + rebuild while DNS is unavailable: cache must survive and be reused.
proto_hysteria_teardown "$CFG"
echo "1" > "$BIN/hysteria2-ppp.resolve_rc"
rm -f "$BIN/hysteria2-ppp.resolve_out"
json_init
json_add_string proto hysteria
json_add_string server 'pool.example.net'
json_add_string auth 'token-1'
json_add_string username 'user@example.net'
json_add_string password 'pass word'
json_add_string dns_discovery '1'
json_add_string port_hop_enabled '1'
json_add_string port_hop_range '20000-50000'
run_setup
chk "10h. DNS failure on rebuild reuses cached servers instead of evicting all" \
	"$SETUP_RC|$(meta_line slots)|$(sed -n 1p "$RUN/hysteria-$CFG-1.yaml");$(sed -n 1p "$RUN/hysteria-$CFG-2.yaml")" \
	"0|2|server: '198.51.100.10:20000-50000';server: '198.51.100.11:20000-50000'"

# Changing discovery inputs invalidates the cache so stale servers are not reused for another domain.
json_init
json_add_string proto hysteria
json_add_string server 'other.example.net'
json_add_string auth 'token-1'
json_add_string username 'user@example.net'
json_add_string password 'pass word'
json_add_string dns_discovery '1'
json_add_string port_hop_enabled '1'
json_add_string port_hop_range '20000-50000'
run_setup
chk "10i. changed server domain does not reuse cache from previous domain" \
	"$SETUP_RC|$(said "$ERRORS")" "1|$CFG DNS_RESOLVE_FAILED;"

# --- 11. validation of port hop and DNS override errors -------------------------

fresh
json_add_string port_hop_enabled '1'
run_setup
chk "11a. missing port_hop_range: PORT_HOP_RANGE_MISSING and block" \
	"$SETUP_RC|$(said "$ERRORS")|$(said "$BLOCKS")" "1|$CFG PORT_HOP_RANGE_MISSING;|$CFG;"

fresh
json_add_string port_hop_enabled '1'
json_add_string port_hop_range '443'
run_setup
chk "11b. single-port port_hop_range: PORT_HOP_RANGE_INVALID and block" \
	"$SETUP_RC|$(said "$ERRORS")|$(said "$BLOCKS")" "1|$CFG PORT_HOP_RANGE_INVALID;|$CFG;"

fresh
json_add_string hop_interval '3s'
run_setup
chk "11c. hop_interval below 5s: HOP_INTERVAL_INVALID and block" \
	"$SETUP_RC|$(said "$ERRORS")|$(said "$BLOCKS")" "1|$CFG HOP_INTERVAL_INVALID;|$CFG;"

fresh
json_add_string dns_discovery '1'
json_add_string dns_server 'http://1.1.1.1/dns-query'
run_setup
chk "11d. invalid dns_server override: DNS_SERVER_INVALID and block" \
	"$SETUP_RC|$(said "$ERRORS")|$(said "$BLOCKS")" "1|$CFG DNS_SERVER_INVALID;|$CFG;"

fresh
json_add_string dns_discovery '1'
json_add_string camouflage_enabled '1'
json_add_string camouflage_server_ip '198.51.100.1'
run_setup
chk "11e. camouflage_server_ip with dns_discovery: CAMOUFLAGE_SERVER_IP_MULTILINK and block" \
	"$SETUP_RC|$(said "$ERRORS")|$(said "$BLOCKS")" "1|$CFG CAMOUFLAGE_SERVER_IP_MULTILINK;|$CFG;"

# --- 12. per-link Brutal bandwidth override, BBR default, validation ---

fresh
json_add_string bandwidth_down '25Mbps'
json_add_string bandwidth_up '5Mbps'
run_setup
chk "12a. explicit download and upload rates succeed" "$SETUP_RC" "0"
has "12b. normalized upload and download bandwidths are written" \
	"$(said "$RUN/hysteria-$CFG-1.yaml")" "bandwidth:;  up: '5 mbps';  down: '25 mbps';ppp:;"

fresh
json_add_string bandwidth_down '0'
json_add_string bandwidth_up 'bbr'
run_setup
chk "12c. setting 0/bbr omits bandwidth block entirely" "$SETUP_RC" "0"
lacks "12d. no bandwidth block when BBR is active in both directions" \
	"$(said "$RUN/hysteria-$CFG-1.yaml")" "bandwidth:"

fresh
json_add_string bandwidth_down '10'
run_setup
chk "12e. unitless bandwidth_down is rejected with BANDWIDTH_INVALID and block" \
	"$SETUP_RC|$(said "$ERRORS")|$(said "$BLOCKS")" "1|$CFG BANDWIDTH_INVALID;|$CFG;"

# --- 13. fail-open holder floor across single-server and multilink cycles ---

fresh
run_setup
lacks "13a. first single-server dial is gated" "$(pty_word)" "HYSTERIA_PPP_ADMISSION='off'"
printf 'state=down\nreason=LINK_DEGRADED\ndetail=download path failed admission check (down=11/24 need=16 size=1213B ceiling=1213B elapsed=2s)\n' \
	> "$RUN/hysteria-$CFG-1.client"
proto_hysteria_teardown "$CFG"
seed_config
run_setup
has "13b. after single-server refusal, next dial fails open" "$(pty_word)" "HYSTERIA_PPP_ADMISSION='off'"
chk "13c. fail-open notifies netifd of LINK_DEGRADED without blocking restart" \
	"$(said "$ERRORS")|$(said "$BLOCKS")" "$CFG LINK_DEGRADED;|"
has "13d. fail-open records reason in slot lasterr" \
	"$(said "$RUN/hysteria-$CFG-1.lasterr")" "code=LINK_DEGRADED;"

fresh
json_add_string extra_server '198.51.100.20:443'
run_setup
printf 'pid=111\nrole=holder\nstate=dialling\n' > "$RUN/hysteria-$CFG-1.state"
printf 'state=down\nreason=LINK_DEGRADED\ndetail=download path failed admission check (down=6/24 need=16 size=1213B ceiling=1213B elapsed=2s)\n' \
	> "$RUN/hysteria-$CFG-1.client"
proto_hysteria_teardown "$CFG"

seed_config
json_add_string extra_server '198.51.100.20:443'
run_setup
lacks "13e. bundle does not fail open while slot 2 is untried" "$(pty_word)" "HY_FLOOR_SLOT="
printf 'pid=222\nrole=holder\nstate=dialling\n' > "$RUN/hysteria-$CFG-2.state"
printf 'state=down\nreason=LINK_DEGRADED\ndetail=download path failed admission check (down=13/24 need=16 size=1213B ceiling=1213B elapsed=2s)\n' \
	> "$RUN/hysteria-$CFG-2.client"
proto_hysteria_teardown "$CFG"

seed_config
json_add_string extra_server '198.51.100.20:443'
run_setup
has "13f. once all bundle candidates are refused, setup dials least-bad slot 2 fail-open" \
	"$(pty_word)" "HY_FLOOR_SLOT='2' "
has "13g. slot 2 lasterr preserves least-bad admission metrics" \
	"$(said "$RUN/hysteria-$CFG-2.lasterr")" "down=13/24"

# --- 14. max_links validation, explicit cap, RAM-aware auto tiers, and pre-derived PSK ---

fresh
json_add_string max_links '17'
run_setup
chk "14a. max_links above 16 is rejected with MAX_LINKS_INVALID and block" \
	"$SETUP_RC|$(said "$ERRORS")|$(said "$BLOCKS")" "1|$CFG MAX_LINKS_INVALID;|$CFG;"

fresh
json_add_string max_links 'bogus'
run_setup
chk "14b. non-numeric max_links is rejected with MAX_LINKS_INVALID and block" \
	"$SETUP_RC|$(said "$ERRORS")|$(said "$BLOCKS")" "1|$CFG MAX_LINKS_INVALID;|$CFG;"

fresh
json_add_string extra_server '198.51.100.20:443
198.51.100.21:443
198.51.100.22:443'
json_add_string max_links '2'
run_setup
chk "14c. explicit max_links=2 caps a 4-server bundle to 2 slots" \
	"$SETUP_RC|$(sed -n 's/^slots=//p' "$RUN/hysteria-$CFG.meta")" "0|2"

fresh
json_add_string extra_server '198.51.100.20:443
198.51.100.21:443
198.51.100.22:443
198.51.100.23:443
198.51.100.24:443'
hysteria_mem_total_kb() { echo 131072; }
run_setup
chk "14d. auto max_links caps a 128 MB router at 4 slots" \
	"$SETUP_RC|$(sed -n 's/^slots=//p' "$RUN/hysteria-$CFG.meta")" "0|4"

hysteria_mem_total_kb() { echo 65536; }
chk "14e. auto tier for 64 MB router is 2" "$(hysteria_effective_max_links auto)" "2"
hysteria_mem_total_kb() { echo 262144; }
chk "14f. auto tier for 256 MB router is 8" "$(hysteria_effective_max_links "")" "8"
hysteria_mem_total_kb() { echo 496724; }
chk "14g. auto tier for 512 MB router is 16" "$(hysteria_effective_max_links 0)" "16"
hysteria_mem_total_kb() { return 1; }
chk "14h. unreadable meminfo fails open to 16" "$(hysteria_effective_max_links auto)" "16"

fresh
rm -f "$BIN/hysteria2-ppp.derive_seen"
printf '%s\n' 'QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=' > "$BIN/hysteria2-ppp.derive_out"
json_add_string extra_server '198.51.100.20:443'
json_add_string camouflage_enabled '1'
run_setup
chk "14i. setup with camouflage pre-derives PSK once across all slots" \
	"$SETUP_RC|$(wc -l < "$BIN/hysteria2-ppp.derive_seen" | tr -d ' ')" "0|1"
has "14j. slot 1 YAML receives pre-derived camouflage.secret" \
	"$(said "$RUN/hysteria-$CFG-1.yaml")" "  secret: 'QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=';"
has "14k. slot 2 YAML receives pre-derived camouflage.secret" \
	"$(said "$RUN/hysteria-$CFG-2.yaml")" "  secret: 'QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=';"

fresh
rm -f "$BIN/hysteria2-ppp.derive_seen"
printf '%s\n' 'QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=' > "$BIN/hysteria2-ppp.derive_out"
json_add_string transport 'dual'
json_add_string faketcp_sni 'www.bing.com'
run_setup
chk "14l. Fake-TCP with Fake-SNI and no camouflage pre-derives PSK once" \
	"$SETUP_RC|$(wc -l < "$BIN/hysteria2-ppp.derive_seen" | tr -d ' ')" "0|1"
has "14m. Fake-TCP slot YAML receives pre-derived faketcp.secret" \
	"$(said "$RUN/hysteria-$CFG-2.yaml")" "    secret: 'QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=';"
rm -f "$BIN/hysteria2-ppp.derive_out" "$BIN/hysteria2-ppp.derive_seen"

# --- 15. max_links with DNS SD keeps all LACs in rotation pool ----------------

fresh
rm -f "$BIN/hysteria2-ppp-link.seen"
json_init
json_add_string proto hysteria
json_add_string server 'pool.example.net'
json_add_string auth 'token-1'
json_add_string username 'user@example.net'
json_add_string password 'pass word'
json_add_string dns_discovery '1'
json_add_string max_links '2'
printf '198.51.100.11:443\tpool.example.net\n198.51.100.12:443\tpool.example.net\n198.51.100.13:443\tpool.example.net\n198.51.100.14:443\tpool.example.net\n198.51.100.15:443\tpool.example.net\n' \
	> "$BIN/hysteria2-ppp.resolve_out"
run_setup
sleep 1
chk "15a. DNS SD with max_links=2 keeps all 5 LAC slots instead of truncating" \
	"$SETUP_RC|$(meta_line multilink)|$(meta_line slots)|$(meta_line max_links)|$([ -f "$RUN/hysteria-$CFG-5.yaml" ] && echo ok || echo missing)" \
	"0|1|5|2|ok"
has "15b. holder dialer receives full 5-slot pool and max_active=2" \
	"$(pty_word)" "hysteria2-ppp-dial '$CFG' '5' '2'"
chk "15c. only max_links=2 supervisors are spawned, each with pool=5 cap=2" \
	"$(sort "$BIN/hysteria2-ppp-link.seen" | tr '\n' ';')" \
	"$CFG 1 5 2;$CFG 2 5 2;"

# max_links=1 with DNS SD keeps all discovered LACs in a single-link rotation pool.
fresh
rm -f "$BIN/hysteria2-ppp-link.seen"
json_init
json_add_string proto hysteria
json_add_string server 'pool.example.net'
json_add_string auth 'token-1'
json_add_string username 'user@example.net'
json_add_string password 'pass word'
json_add_string dns_discovery '1'
json_add_string max_links '1'
printf '198.51.100.11:443\tpool.example.net\n198.51.100.12:443\tpool.example.net\n198.51.100.13:443\tpool.example.net\n198.51.100.14:443\tpool.example.net\n' \
	> "$BIN/hysteria2-ppp.resolve_out"
run_setup
chk "15d. DNS SD with max_links=1 keeps all 4 LACs and disables multilink" \
	"$SETUP_RC|$(meta_line multilink)|$(meta_line slots)|$(meta_line max_links)|$([ -f "$RUN/hysteria-$CFG-4.yaml" ] && echo ok || echo missing)" \
	"0|0|4|1|ok"
has "15e. single-link DNS SD pool still uses rotating dialer across all 4 LACs" \
	"$(pty_word)" "hysteria2-ppp-dial '$CFG' '4' '1'"
chk "15f. max_links=1 spawns zero member supervisors" \
	"$([ -s "$BIN/hysteria2-ppp-link.seen" ] && echo spawned || echo none)" "none"

# Dual transport with DNS SD + max_links=2 keeps all LACs (UDP + Fake-TCP), not just LAC 1.
fresh
rm -f "$BIN/hysteria2-ppp-link.seen"
json_init
json_add_string proto hysteria
json_add_string server 'pool.example.net'
json_add_string auth 'token-1'
json_add_string username 'user@example.net'
json_add_string password 'pass word'
json_add_string dns_discovery '1'
json_add_string transport 'dual'
json_add_string max_links '2'
printf '198.51.100.11:443\tpool.example.net\n198.51.100.12:443\tpool.example.net\n198.51.100.13:443\tpool.example.net\n' \
	> "$BIN/hysteria2-ppp.resolve_out"
run_setup
chk "15g. dual-transport DNS SD with max_links=2 keeps all 6 slots (3 LACs x 2)" \
	"$SETUP_RC|$(meta_line slots)|$(meta_line max_links)|$([ -f "$RUN/hysteria-$CFG-6.yaml" ] && echo ok || echo missing)" \
	"0|6|2|ok"

# --- 16. holder redial advances past pppd-first LCP timeout (Mythos 5.2) ------

# Dual-transport 4 slots: slot 1 (udp node1) & slot 2 (faketcp node1) fail with
# client errors; slot 3 (udp node2) times out in pppd LCP first so the client is
# signalled mid-connect and writes no .client file. The next dial must take slot 4.
fresh
json_add_string extra_server '198.51.100.20:443'
json_add_string transport 'dual'
run_setup
# Slot 1: client error
printf 'pid=999991\nrole=holder\nstate=dialling\n' > "$RUN/hysteria-$CFG-1.state"
printf 'state=down\nreason=LINK_DOWN\n' > "$RUN/hysteria-$CFG-1.client"
ERROR=16 proto_hysteria_teardown "$CFG"

seed_config
json_add_string extra_server '198.51.100.20:443'
json_add_string transport 'dual'
run_setup
chk "16a. after slot 1 client error, next claim takes slot 2" \
	"$(hysteria_claim_slot "$CFG" 4)" "2"
printf 'pid=999992\nrole=holder\nstate=dialling\n' > "$RUN/hysteria-$CFG-2.state"
printf 'state=down\nreason=LINK_DOWN\n' > "$RUN/hysteria-$CFG-2.client"
ERROR=16 proto_hysteria_teardown "$CFG"

seed_config
json_add_string extra_server '198.51.100.20:443'
json_add_string transport 'dual'
run_setup
chk "16b. after slots 1-2 client errors, next claim takes slot 3" \
	"$(hysteria_claim_slot "$CFG" 4)" "3"
# Slot 3: pppd timed out first -> NO .client file at all, ERROR=16
printf 'pid=999993\nrole=holder\nstate=dialling\n' > "$RUN/hysteria-$CFG-3.state"
rm -f "$RUN/hysteria-$CFG-3.client"
ERROR=16 proto_hysteria_teardown "$CFG"

seed_config
json_add_string extra_server '198.51.100.20:443'
json_add_string transport 'dual'
run_setup
chk "16c. after slot 3 pppd-first timeout with no .client file, next claim takes slot 4" \
	"$(hysteria_claim_slot "$CFG" 4)" "4"

# Also works when $ERROR is empty if the holder pid already exited without .client.
fresh
json_add_string extra_server '198.51.100.20:443'
json_add_string transport 'dual'
run_setup
printf 'pid=999991\nrole=holder\nstate=dialling\n' > "$RUN/hysteria-$CFG-1.state"
rm -f "$RUN/hysteria-$CFG-1.client"
ERROR="" proto_hysteria_teardown "$CFG"
seed_config
json_add_string extra_server '198.51.100.20:443'
json_add_string transport 'dual'
run_setup
chk "16d. dead holder with no .client and empty ERROR still advances to slot 2" \
	"$(hysteria_claim_slot "$CFG" 4)" "2"

# User ifdown while a holder is actively dialling (live pid, empty ERROR, no .client)
# must NOT leave a failure record that makes the next ifup skip slot 1.
fresh
json_add_string extra_server '198.51.100.20:443'
json_add_string transport 'dual'
run_setup
printf 'pid=%s\nrole=holder\nstate=dialling\n' "$$" > "$RUN/hysteria-$CFG-1.state"
rm -f "$RUN/hysteria-$CFG-1.client"
ERROR="" proto_hysteria_teardown "$CFG"
seed_config
json_add_string extra_server '198.51.100.20:443'
json_add_string transport 'dual'
run_setup
chk "16e. user ifdown during active dial does not poison floor; next ifup starts at slot 1" \
	"$(hysteria_claim_slot "$CFG" 4)" "1"

# User stop with pppd EXIT_USER_REQUEST (ERROR=5) also leaves next ifup clean at slot 1.
fresh
json_add_string extra_server '198.51.100.20:443'
json_add_string transport 'dual'
run_setup
printf 'pid=999991\nrole=holder\nstate=dialling\n' > "$RUN/hysteria-$CFG-1.state"
rm -f "$RUN/hysteria-$CFG-1.client"
ERROR=5 proto_hysteria_teardown "$CFG"
seed_config
json_add_string extra_server '198.51.100.20:443'
json_add_string transport 'dual'
run_setup
chk "16f. pppd EXIT_USER_REQUEST (ERROR=5) does not poison floor; next ifup starts at slot 1" \
	"$(hysteria_claim_slot "$CFG" 4)" "1"

# --- 17. hysteria-mgr registration preserves netifd's JSON config object ------
# Regression test: _hysteria_mgr_register_json calls json_init, so it MUST run
# inside a subshell; otherwise it wipes pppname, keepalive_adaptive, username,
# password, peerdns, etc. before ppp_generic_setup runs.

json_add_boolean() { :; }
json_add_int() { :; }
json_add_array() { :; }
json_close_array() { :; }
json_add_object() { :; }
json_close_object() { :; }
json_dump() { printf '{"stub":true}\n'; }

UBUS_LOG="$OUT/ubus.log"
ubus() {
	echo "$*" >> "$UBUS_LOG"
	printf '{"ok":true}\n'
}
jsonfilter() {
	printf 'true\n'
}

fresh
rm -f "$UBUS_LOG"
hysteria_mgr_running() { return 0; }
json_add_string extra_server '198.51.100.20:443'
run_setup
chk "17a. setup with hysteria-mgr active succeeds" "$SETUP_RC" "0"
has "17b. netifd JSON state survives hysteria_mgr_register (pppname, norelease, keepalive_adaptive, credentials)" \
	"$(said "$STATE")" "${SEEDED}extra_server=198.51.100.20:443;pppname=hy-$CFG;norelease=1;keepalive_adaptive=0;"
lacks "17c. ubus call argv never carries PPP password or Hysteria auth token" \
	"$(said "$UBUS_LOG")" "pass word"
lacks "17d. ubus call argv never carries Hysteria auth token" \
	"$(said "$UBUS_LOG")" "token-1"
chk "17e. setup payload file is cleaned up after registration" \
	"$([ -e "$RUN/hysteria-mgr/$CFG.setup.json" ] && echo left || echo gone)" "gone"

DONE=1
exit $fail
