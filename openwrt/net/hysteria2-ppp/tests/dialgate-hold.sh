#!/bin/sh
# Exercises the parts of the connectivity dial gate that decide whether a hold
# can ever be released, and the code underneath them that the other suites
# replace with a stand-in.
#
#   sh openwrt/net/hysteria2-ppp/tests/dialgate-hold.sh
#
# Runs anywhere with a POSIX shell, and like the other suites it is worth
# running under more than one:
#
#   for sh in dash bash busybox\ sh; do $sh tests/dialgate-hold.sh; done
#
#   Section 1  the shipped readers themselves, against stand-ins of the system
#              commands under them: the readers of UCI, of netifd's status
#              document and of connectivityd's "enabled" option, the two facts
#              on disk that say connectivityd is installed and will be started
#              (the third fact is a variable from case 1a on), the three-valued
#              ubus question, the command-line test that tells this package's
#              processes from a recycled pid, and the forgetting of options
#              deleted from UCI.
#   Section 2  two WANs with no uplink named. The handler follows the rollup,
#              so the hold must too, or a router with one good WAN keeps a
#              tunnel down for the other.
#   Section 3  the sweeper releases when no verdict can ever come and when the
#              gate names nothing that can be an uplink, and holds through a
#              plain "unknown".
#   Section 4  netifd not saying whether the interface is available is not
#              netifd saying that it is.
#   Section 5  a recycled pid in the lock, in the guard beside it and in the
#              sweeper's pid file.
#   Section 6  the hotplug file.
#   Section 7  the sweeper's loop and "ensure".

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

fail=0
chk() {
	if [ "$2" = "$3" ]; then
		echo "  ok   $1"
	else
		echo "  FAIL $1: got '$2' want '$3'"
		fail=1
	fi
}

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

NOW=100000
hysteria_uptime() { echo "$NOW"; }

# /proc, as a scratch directory, so that the shipped reader of a command line
# is what runs.
hysteria_dialgate_proc_dir() { echo "$BASE/proc"; }
seed_proc() {
	local pid="$1"
	shift
	mkdir -p "$BASE/proc/$pid"
	printf '%s\000' "$@" > "$BASE/proc/$pid/cmdline"
}
seed_gate_proc() {
	seed_proc "$1" /bin/sh /usr/libexec/hysteria2-ppp-dialgate watchdog
}

# --- 1. the shipped readers ---------------------------------------------------

# UCI, as base-files gives it to a shell: a load fills CONFIG_SECTIONS and one
# CONFIG_<section>_<option> variable for each option, with the section's type
# in CONFIG_<section>_TYPE, and the four functions below read them. A case
# seeds those variables and names the one package that can be loaded, so a
# reader that loads another package reads nothing. The functions are defined
# by a call, and every case calls it inside a subshell, so that nothing below
# this section sees them.
uci_stand_ins() {
	config_load() { [ "$UCI_OK" = 1 ] && [ "$1" = "$UCI_PACKAGE" ]; }
	config_get() {
		case "$3" in
		"") eval "printf '%s\\n' \"\${CONFIG_${1}_${2}:-\${4}}\"" ;;
		*) eval "$1=\${CONFIG_${2}_${3}:-\${4}}" ;;
		esac
	}
	config_get_bool() {
		local _tmp
		config_get _tmp "$2" "$3" "$4"
		case "$_tmp" in
		1 | on | true | yes | enabled) _tmp=1 ;;
		0 | off | false | no | disabled) _tmp=0 ;;
		*) _tmp="$4" ;;
		esac
		eval "$1=\$_tmp"
	}
	config_foreach() {
		local ___function="$1" ___type="$2" section cfgtype
		for section in $CONFIG_SECTIONS; do
			config_get cfgtype "$section" TYPE
			[ -n "$___type" ] && [ "$cfgtype" != "$___type" ] && continue
			"$___function" "$section"
		done
	}
}

# connectivity.globals.enabled, through the shipped reader. The first argument
# says whether the load works, the second is the option's value, and "absent"
# is a section without the option.
conn_enabled_of() {
	(
		uci_stand_ins
		UCI_OK="$1"
		UCI_PACKAGE=connectivity
		CONFIG_SECTIONS=globals
		CONFIG_globals_TYPE=globals
		[ "$2" = absent ] || CONFIG_globals_enabled="$2"
		out=$(hysteria_dialgate_conn_enabled)
		printf 'rc=%s[%s]' "$?" "$out"
	)
}
chk "1A. enabled 1 reads as 1" "$(conn_enabled_of 1 1)" "rc=0[1]"
chk "1B. enabled 0 reads as 0" "$(conn_enabled_of 1 0)" "rc=0[0]"
chk "1C. a spelling of 'no' reads as 0" "$(conn_enabled_of 1 off)" "rc=0[0]"
chk "1D. a section without the option reads as 1, as the daemon's init script reads it" \
	"$(conn_enabled_of 1 absent)" "rc=0[1]"
chk "1E. a configuration with no globals section reads the same" \
	"$(
		uci_stand_ins
		UCI_OK=1
		UCI_PACKAGE=connectivity
		CONFIG_SECTIONS=""
		out=$(hysteria_dialgate_conn_enabled)
		printf 'rc=%s[%s]' "$?" "$out"
	)" "rc=0[1]"
chk "1F. a load that fails reads as nothing, and fails" \
	"$(conn_enabled_of 0 1)" "rc=1[]"
chk "1G. the package it loads is connectivity" \
	"$(
		uci_stand_ins
		UCI_OK=1
		UCI_PACKAGE=network
		CONFIG_globals_enabled=1
		out=$(hysteria_dialgate_conn_enabled)
		printf 'rc=%s[%s]' "$?" "$out"
	)" "rc=1[]"

# The same reader called in a shell that has the network configuration loaded.
# It runs in a subshell of its own, so what the caller loaded is as it was.
chk "1H. it leaves the configuration its caller loaded alone" \
	"$(
		uci_stand_ins
		UCI_OK=1
		UCI_PACKAGE=connectivity
		CONFIG_SECTIONS="hyena wan"
		config_load() {
			[ "$1" = connectivity ] || return 1
			CONFIG_SECTIONS=globals
			CONFIG_globals_enabled=0
		}
		hysteria_dialgate_conn_enabled > /dev/null
		printf '%s/%s' "$CONFIG_SECTIONS" "${CONFIG_globals_enabled-unset}"
	)" "hyena wan/unset"

# The network configuration, through the shipped loader and readers: two
# hysteria interfaces, two interfaces of other protocols, and a section of
# another type that carries the protocol's name.
net_uci() {
	(
		uci_stand_ins
		UCI_OK="$1"
		UCI_PACKAGE=network
		shift
		_HYSTERIA_DIALGATE_UCI=0
		CONFIG_SECTIONS="loopback wan hyena hy2 dev0"
		CONFIG_loopback_TYPE=interface
		CONFIG_loopback_proto=static
		CONFIG_wan_TYPE=interface
		CONFIG_wan_proto=dhcp
		CONFIG_hyena_TYPE=interface
		CONFIG_hyena_proto=hysteria
		CONFIG_hyena_connectivity_gate=wwan
		CONFIG_hy2_TYPE=interface
		CONFIG_hy2_proto=hysteria
		CONFIG_hy2_unnumbered=lan
		CONFIG_dev0_TYPE=device
		CONFIG_dev0_proto=hysteria
		"$@"
	)
}
list_interfaces() {
	local out rc
	out=$(hysteria_dialgate_interfaces)
	rc=$?
	# shellcheck disable=SC2086
	printf 'rc=%s[%s]' "$rc" "$(echo $out)"
}
read_option() {
	local out rc
	out=$(hysteria_dialgate_option "$1" "$2")
	rc=$?
	printf 'rc=%s[%s]' "$rc" "$out"
}
chk "1I. the interfaces of this protocol are listed, and no other section" \
	"$(net_uci 1 list_interfaces)" "rc=0[hyena hy2]"
chk "1J. a configuration that cannot be loaded is a failure, not an empty list" \
	"$(net_uci 0 list_interfaces)" "rc=1[]"
chk "1K. an option is read from the section it is asked for" \
	"$(net_uci 1 read_option hyena connectivity_gate)" "rc=0[wwan]"
chk "1L. an option the section does not have reads as nothing" \
	"$(net_uci 1 read_option hy2 connectivity_gate)" "rc=0[]"
chk "1M. and no option can be read from a configuration that cannot be loaded" \
	"$(net_uci 0 read_option hyena connectivity_gate)" "rc=1[]"
chk "1N. the gate's uplink comes from that option" \
	"$(net_uci 1 hysteria_dialgate_gate_uplink hyena)" "wwan"
chk "1O. an interface with 'option unnumbered' is seen as one" \
	"$(net_uci 1 hysteria_dialgate_unnumbered hy2 && echo yes || echo no)" "yes"
chk "1P. and one without it is not" \
	"$(net_uci 1 hysteria_dialgate_unnumbered hyena && echo yes || echo no)" "no"
chk "1Q. a section's type is what makes a name an interface" \
	"$(net_uci 1 read_option wan TYPE)/$(net_uci 1 read_option dev0 TYPE)" \
	"rc=0[interface]/rc=0[device]"

# netifd's status document for one interface, as "ubus call
# network.interface.<name> status" prints it, read by the shipped probe. Each
# of the four flags is true, false or absent. jsonfilter prints a boolean as
# the word, and nothing for a path that matches nothing.
status_doc() {
	echo '{'
	[ "$1" = absent ] || echo "	\"up\": $1,"
	[ "$2" = absent ] || echo "	\"pending\": $2,"
	[ "$3" = absent ] || echo "	\"available\": $3,"
	[ "$4" = absent ] || echo "	\"autostart\": $4,"
	echo '	"dynamic": false,'
	echo '	"proto": "hysteria",'
	echo '	"data": {}'
	echo '}'
}
probe_of() {
	(
		DOC="$1"
		DOC_RC="${2:-0}"
		ubus() {
			printf '%s\n' "$*" >> "$BASE/ubus.args"
			[ "$DOC_RC" = 0 ] || return "$DOC_RC"
			printf '%s\n' "$DOC"
		}
		jsonfilter() {
			local key=""
			while [ "$#" -gt 1 ]; do
				[ "$1" = -e ] && key=${2#@.}
				shift
			done
			sed -n "s/^[[:space:]]*\"$key\": \\([a-z]*\\),\\{0,1\\}\$/\\1/p"
		}
		if hysteria_dialgate_probe hyena; then
			printf 'up=%s pending=%s autostart=%s available=%s' \
				"$HY_DG_UP" "$HY_DG_PENDING" "$HY_DG_AUTOSTART" "$HY_DG_AVAILABLE"
		else
			printf 'failed'
		fi
	)
}
mkdir -p "$BASE"
chk "1R. the four flags are read from the document, each from its own field" \
	"$(probe_of "$(status_doc false true true false)")" \
	"up=0 pending=1 autostart=0 available=1"
chk "1S. and each the other way round" \
	"$(probe_of "$(status_doc true false false true)")" \
	"up=1 pending=0 autostart=1 available=0"
chk "1T. a flag netifd did not give is left empty, not read as false" \
	"$(probe_of "$(status_doc absent absent absent absent)")" \
	"up= pending= autostart= available="
chk "1U. one absent flag does not disturb the other three" \
	"$(probe_of "$(status_doc false absent true true)")" \
	"up=0 pending= autostart=1 available=1"
chk "1V. an interface netifd does not know fails the probe" \
	"$(probe_of "" 4)" "failed"
chk "1W. and so does an answer with nothing in it" "$(probe_of "")" "failed"
rm -f "$BASE/ubus.args"
probe_of "$(status_doc false false true true)" > /dev/null
chk "1X. the document is asked for once, with a limit of three seconds" \
	"$(cat "$BASE/ubus.args" 2>/dev/null)" "-t 3 call network.interface.hyena status"
rm -f "$BASE/ubus.args"

# The three facts, against a scratch root. Each path is a function in the
# shipped code for exactly this. The third fact is a variable from here on;
# its shipped reader is what 1A to 1H run.
ROOT="$BASE/root"
hysteria_dialgate_conn_binary() { echo "$ROOT/usr/sbin/connectivityd"; }
hysteria_dialgate_conn_rcdir() { echo "$ROOT/etc/rc.d"; }
ENABLED=1
hysteria_dialgate_conn_enabled() {
	[ -n "$ENABLED" ] || return 1
	printf '%s' "$ENABLED"
}
root_reset() {
	rm -rf "$ROOT"
	mkdir -p "$ROOT/usr/sbin" "$ROOT/etc/rc.d"
	: > "$ROOT/usr/sbin/connectivityd"
	chmod +x "$ROOT/usr/sbin/connectivityd"
	: > "$ROOT/etc/rc.d/S21connectivityd"
	ENABLED=1
}
present() { hysteria_dialgate_connectivityd && echo present || echo absent; }

root_reset
chk "1a. installed, linked and enabled is present" "$(present)" "present"

root_reset
rm -f "$ROOT/usr/sbin/connectivityd"
chk "1b. no binary is absent" "$(present)" "absent"

root_reset
chmod -x "$ROOT/usr/sbin/connectivityd"
chk "1c. a binary that cannot be executed is absent" "$(present)" "absent"

root_reset
rm -f "$ROOT/etc/rc.d/S21connectivityd"
chk "1d. no start link is absent" "$(present)" "absent"

root_reset
rm -f "$ROOT/etc/rc.d/S21connectivityd"
: > "$ROOT/etc/rc.d/K89connectivityd"
chk "1e. a stop link alone is absent" "$(present)" "absent"

for slot in S5 S100; do
	root_reset
	rm -f "$ROOT/etc/rc.d/S21connectivityd"
	: > "$ROOT/etc/rc.d/${slot}connectivityd"
	chk "1f-$slot. a start link in another slot is present" "$(present)" "present"
done

root_reset
ENABLED=0
chk "1g. enabled 0 is absent" "$(present)" "absent"

root_reset
ENABLED=""
chk "1h. a configuration that cannot be read is absent" "$(present)" "absent"

# The ubus question, with ubus as a function.
UBUS_OUT=""
UBUS_RC=0
ubus() {
	[ -n "$UBUS_OUT" ] && echo "$UBUS_OUT"
	return "$UBUS_RC"
}
has() {
	hysteria_dialgate_ubus_has connectivity
	echo "$?"
}
UBUS_OUT=connectivity
UBUS_RC=0
chk "1i. an object ubus lists is there" "$(has)" "0"
UBUS_OUT=""
UBUS_RC=4
chk "1j. 'not found' is an answer: not there" "$(has)" "1"
UBUS_OUT=""
UBUS_RC=0
chk "1k. so is an empty list" "$(has)" "1"
UBUS_OUT=""
UBUS_RC=255
chk "1l. a bus that cannot be reached is no answer" "$(has)" "2"
UBUS_OUT=""
UBUS_RC=7
chk "1m. nor is a call that timed out" "$(has)" "2"
UBUS_OUT="connectivity.other"
UBUS_RC=0
chk "1n. nor is a list of something else" "$(has)" "2"

# The request for a fresh probe. It is sent in the background and its answer is
# never read, so a daemon that is not on the bus costs the caller nothing.
ubus() {
	printf '%s\n' "$*" >> "$BASE/ubus.log"
	return 4
}
ubus_log() { cat "$BASE/ubus.log" 2>/dev/null; }
hysteria_dialgate_ubus_has connectivity
chk "1n1. the question is asked with a limit of three seconds" \
	"$(ubus_log)" "-t 3 list connectivity"
rm -f "$BASE/ubus.log"
hysteria_dialgate_recheck wan
rc=$?
wait
chk "1n2. a fresh probe is asked for by uplink name" \
	"$(ubus_log)" '-t 2 call connectivity recheck {"uplink":"wan","source":"hysteria"}'
chk "1n3. and a daemon that does not answer is not an error" "rc=$rc" "rc=0"
rm -f "$BASE/ubus.log"
hysteria_dialgate_recheck ""
wait
chk "1n4. with no name it is asked for every uplink" \
	"$(ubus_log)" '-t 2 call connectivity recheck {"source":"hysteria"}'
rm -f "$BASE/ubus.log"
hysteria_dialgate_recheck 'wan","x":"y'
wait
chk "1n5. a name that could not be an uplink is never sent" "$(ubus_log)" ""

# Which names a gate may be aimed at: one connectivityd publishes, a network
# interface, or an uplink in connectivityd's own configuration.
known() {
	(
		hysteria_dialgate_option() {
			[ "$2" = TYPE ] && [ "$1" = wan ] && printf 'interface'
			return 0
		}
		config_load() { [ "$1" = connectivity ]; }
		config_get() {
			[ "$2" = lte ] && [ "$3" = TYPE ] && eval "$1=uplink"
			return 0
		}
		hysteria_dialgate_uplink_known "$1" && echo known || echo unknown
	)
}
mkdir -p "$BASE/connectivity/uplink"
printf "state='portal'\n" > "$BASE/connectivity/uplink/usb0"
chk "1n6. an uplink connectivityd publishes is known" "$(known usb0)" "known"
chk "1n7. so is a network interface with no verdict yet" "$(known wan)" "known"
chk "1n8. and an uplink in connectivityd's configuration" "$(known lte)" "known"
chk "1n9. a name that is none of these is not" "$(known wann)" "unknown"
rm -rf "$BASE/connectivity"

# Whose pid it is.
rm -rf "$BASE/proc"
seed_gate_proc 4242
chk "1o. the front end is one of the gate's own" \
	"$(hysteria_dialgate_pid_is_gate 4242 && echo ours || echo other)" "ours"
rm -rf "$BASE/proc"
seed_proc 4242 /usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf
chk "1p. another program with that pid is not" \
	"$(hysteria_dialgate_pid_is_gate 4242 && echo ours || echo other)" "other"
rm -rf "$BASE/proc"
chk "1q. nor is a pid that is gone" \
	"$(hysteria_dialgate_pid_is_gate 4242 && echo ours || echo other)" "other"
chk "1r. nor is something that is not a pid" \
	"$(hysteria_dialgate_pid_is_gate "../4242" && echo ours || echo other)" "other"
chk "1s. nor is nothing" \
	"$(hysteria_dialgate_pid_is_gate "" && echo ours || echo other)" "other"

# An option deleted from UCI. A load assigns what it finds and does not unset
# what has gone, so a shell that loads again and again has to forget first.
CONFIG_SECTIONS="hyena wan"
CONFIG_hyena_connectivity_gate=wwan
CONFIG_hyena_unnumbered=lan
CONFIG_hyena_proto=hysteria
CONFIG_hyena_TYPE=interface
CONFIG_hyena_server=keep
_HYSTERIA_DIALGATE_UCI=1
hysteria_dialgate_uci_forget
chk "1t. a deleted connectivity_gate does not survive the next load" \
	"${CONFIG_hyena_connectivity_gate-unset}" "unset"
chk "1u. nor a deleted unnumbered" "${CONFIG_hyena_unnumbered-unset}" "unset"
chk "1v. nor the section's protocol and type" \
	"${CONFIG_hyena_proto-unset}/${CONFIG_hyena_TYPE-unset}" "unset/unset"
chk "1w. an option this file does not read is left alone" \
	"${CONFIG_hyena_server-unset}" "keep"
chk "1x. and the next reader loads again" "$_HYSTERIA_DIALGATE_UCI" "0"
unset CONFIG_SECTIONS CONFIG_hyena_server

# The reason tokens.
for reason in curl_missing bind_failed no_probe no_status probe_unsupported \
	probe_broken probe_url_malformed probe_write_failed probe_read_failed \
	probe_no_memory probe_stalled; do
	chk "1y-$reason. $reason is a cannot-probe reason" \
		"$(hysteria_dialgate_reason_cannot_probe "$reason" && echo yes || echo no)" "yes"
done
for reason in startup interface_up device_changed route_changed timeout dns \
	portal_redirect probe_failed probe_later no_uplink ok ""; do
	chk "1z-${reason:-none}. '${reason}' is not" \
		"$(hysteria_dialgate_reason_cannot_probe "$reason" && echo yes || echo no)" "no"
done

# --- everything below drives the rules, with the outside world as variables ---

OPT_GATE=""
OPT_UNNUMBERED=""
# The names /etc/config/network has an interface section for. A named uplink
# is one of these, or is published by connectivityd, or the gate does not
# apply.
NET_IFACES="wan wwan"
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
IFACES="hyena"
hysteria_dialgate_interfaces() { echo "$IFACES"; }

CONND=1
CONN_OBJECT=0
NETIFD_ANSWERS=1
hysteria_dialgate_connectivityd() { [ "$CONND" = 1 ]; }
hysteria_dialgate_ubus_has() {
	case "$1" in
	connectivity) return "$CONN_OBJECT" ;;
	network.interface.*)
		[ "$NETIFD_ANSWERS" = 1 ] || return 2
		[ "$IF_KNOWN" = 1 ] && return 0
		return 1
		;;
	esac
	return 2
}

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
SET_FAILS=0
# The JSON state of the calling shell, the way jshn keeps it: one variable for
# each key, and JSON_UNSET listing them. Every netifd helper that sends a
# notification starts with json_init, which unsets each of them, so the two
# stand-ins below for calls that reach netifd start with it too.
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

# Ticks cost nothing here. The lock's own retry sleeps a second at a time, and
# the sweeper's loop sleeps a tick; both are counted rather than waited for.
# A real process, where one is needed, is started with "command sleep".
SLEPT=0
sleep() {
	SLEPT=$((SLEPT + 1))
	return 0
}

CFG=hyena
gate_field() {
	sed -n "s/^$1=//p" "$(hysteria_dialgate_file "$CFG")" 2>/dev/null
}
held() { [ -f "$(hysteria_dialgate_file "$CFG")" ] && echo held || echo free; }

seed_uplink() {
	mkdir -p "$BASE/connectivity/uplink"
	{
		echo "# Written by connectivityd. Safe to source from a POSIX shell."
		echo "state='$2'"
		echo "previous='unknown'"
		echo "reason='$3'"
		echo "since='$((NOW - 60))'"
	} > "$BASE/connectivity/uplink/$1"
}
seed_rollup() {
	mkdir -p "$BASE/connectivity"
	echo "$1" > "$BASE/connectivity/state"
	rm -f "$BASE/connectivity/reason"
	[ -z "$2" ] || echo "$2" > "$BASE/connectivity/reason"
}
seed_hold() {
	{
		echo "uplink=$1"
		echo "since="
		echo "at=$((NOW - 60))"
	} > "$(hysteria_dialgate_file "$CFG")"
	IF_AVAILABLE=0
}

reset() {
	rm -rf "$BASE"
	mkdir -p "$BASE"
	NOW=100000
	OPT_GATE=""
	OPT_UNNUMBERED=""
	NET_IFACES="wan wwan"
	IFACES="$CFG"
	CONND=1
	CONN_OBJECT=0
	NETIFD_ANSWERS=1
	IF_KNOWN=1
	IF_UP=0
	IF_PENDING=0
	IF_AUTOSTART=1
	IF_AVAILABLE=1
	SET_FAILS=0
	SLEPT=0
	_HYSTERIA_DIALGATE_LIVE_DUE=""
	_HYSTERIA_DIALGATE_LIVE_MISSED=0
	_HYSTERIA_DIALGATE_UCI_SAID=0
}

# The front end, sourced with an action because it dispatches on its own at the
# bottom. "open" over an empty scratch directory lifts nothing.
reset
set -- open
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-dialgate"

# A stand-in for the installed front end, for the two places that start it.
seed_self() {
	cat > "$BASE/self" <<'EOF'
#!/bin/sh
echo "$*" >> "$(dirname "$0")/self.called"
EOF
	chmod +x "$BASE/self"
}
hysteria_dialgate_self() { echo "$BASE/self"; }
self_called() { cat "$BASE/self.called" 2>/dev/null; }

# --- 2. two WANs, no uplink named ---------------------------------------------
#
# wwan is behind a portal and wan works. The rollup is "full", the handler
# would dial, and a hold taken because wwan announced would keep the tunnel
# down on a router with a good WAN.

reset
seed_uplink wwan portal portal_redirect
seed_uplink wan full ok
seed_rollup full
chk "2a. an announcement short of full is refused while the rollup is full" \
	"$(hysteria_dialgate_close "$CFG" wwan portal)" "confirmed"
chk "2b. and netifd is not spoken to" "$(set_log)" ""

reset
seed_uplink wwan portal portal_redirect
seed_uplink wan limited timeout
seed_rollup portal
chk "2c. with no uplink confirmed the interface is held" \
	"$(hysteria_dialgate_close "$CFG" wwan portal; echo "rc=$?")" "rc=0"
chk "2d. for the rollup, which the record spells as no uplink" \
	"$(gate_field uplink)" ""
chk "2e. with no start time, because the rollup has none" "$(gate_field since)" ""

# The other WAN comes good. The announcement is about wan; the hold was taken
# when wwan announced; the rollup is what releases it.
seed_uplink wan full ok
seed_rollup full
clear_log
do_apply wan full
chk "2f. the other WAN reporting full releases a rollup hold" "$(set_log)" "[hyena=1]"
chk "2g. and the record goes" "$(held)" "free"

# Every spelling of "any uplink".
for any in "" 1 yes on true auto; do
	reset
	OPT_GATE="$any"
	seed_uplink wwan portal portal_redirect
	seed_rollup portal
	hysteria_dialgate_close "$CFG" wwan portal > /dev/null
	chk "2h-${any:-unset}. '$any' holds on the rollup" \
		"$(held)/$(gate_field uplink)" "held/"
done

# The sweeper asks the same question.
reset
seed_uplink wwan portal portal_redirect
seed_rollup portal
seed_hold ""
clear_log
hysteria_dialgate_sweep
chk "2i. the sweeper keeps a rollup hold while nothing is confirmed" "$(set_log)" ""
seed_uplink wan full ok
seed_rollup full
hysteria_dialgate_sweep
chk "2j. and releases it when the rollup is full" "$(set_log)" "[hyena=1]"

# The uplink that announced is taken away: its file is deleted with no
# announcement at all. A hold tied to it would have nothing left to release it.
reset
seed_uplink wan full ok
seed_rollup full
seed_hold ""
clear_log
hysteria_dialgate_sweep
chk "2k. a rollup hold does not depend on the uplink that announced" \
	"$(set_log)" "[hyena=1]"

# A record that names an uplink, on an interface that names none: the sweeper
# moves it to the rollup rather than waiting on that uplink.
reset
seed_uplink wwan portal portal_redirect
seed_uplink wan full ok
seed_rollup full
seed_hold wwan
clear_log
hysteria_dialgate_sweep
chk "2l. a hold recorded for one uplink follows the rollup when none is named" \
	"$(set_log)" "[hyena=1]"

# Naming an uplink is the other policy, and it still holds: a second WAN says
# nothing about the interface gated on the first.
reset
OPT_GATE=wwan
seed_uplink wwan portal portal_redirect
seed_uplink wan full ok
seed_rollup full
chk "2m. a named uplink is held whatever the rollup says" \
	"$(hysteria_dialgate_close "$CFG" wwan portal; echo "rc=$?")" "rc=0"
chk "2n. and the record names it" "$(gate_field uplink)" "wwan"
# The hold was taken inside a command substitution, so what netifd would now
# report has to be said again out here.
IF_AVAILABLE=0
clear_log
do_apply wan full
chk "2o. the other WAN reporting full does not release it" "$(set_log)" ""
hysteria_dialgate_sweep
chk "2p. nor does the sweeper" "$(set_log)" ""
seed_uplink wwan full ok
do_apply wwan full
chk "2q. its own uplink reporting full does" "$(set_log)" "[hyena=1]"

# The two faults of a hold that could not be taken.
reset
seed_uplink wan portal portal_redirect
seed_rollup portal
SET_FAILS=1
chk "2r. a hold netifd refuses is reported" \
	"$(hysteria_dialgate_close "$CFG" wan portal)" "netifd_refused"
chk "2s. and leaves no record behind" "$(held)" "free"

reset
seed_uplink wan portal portal_redirect
seed_rollup portal
mkdir -p "$(hysteria_dialgate_file "$CFG").$$"
chk "2t. a record that cannot be written is reported" \
	"$(hysteria_dialgate_close "$CFG" wan portal 2>/dev/null)" "write_failed"
chk "2u. and netifd is not told to hold anything" "$(set_log)" ""

# An announcement that the state file has overtaken. "apply" runs detached and
# behind the lock, so the verdict it was started with can be older than the one
# connectivityd has published by the time it runs, and the file is what counts.
reset
OPT_GATE=wan
seed_uplink wan full ok
seed_rollup full
clear_log
do_apply wan portal
chk "2v. a portal announced for an uplink whose file says full takes no hold" \
	"$(held)/$(set_log)" "free/"

reset
OPT_GATE=wan
seed_uplink wan portal portal_redirect
seed_rollup portal
clear_log
do_apply wan full
chk "2w. and 'full' announced for an uplink whose file says portal takes one" \
	"$(held)/$(set_log)" "held/[hyena=0]"

# --- 3. when no verdict can ever come -----------------------------------------

# Stopped. Each pass is one tick; the question is asked at its own cadence and
# needs consecutive absences.
reset
NOW=1000
seed_hold ""
CONN_OBJECT=1
clear_log
passes=0
while [ "$passes" -lt 200 ] && [ "$(held)" = held ]; do
	passes=$((passes + 1))
	hysteria_dialgate_sweep
	NOW=$((NOW + HYSTERIA_DIALGATE_TICK))
done
chk "3a. a stopped daemon releases the hold" "$(set_log)" "[hyena=1]"
chk "3b. after the consecutive absences the rule asks for, and no sooner" \
	"$([ $(((passes - 1) * HYSTERIA_DIALGATE_TICK)) -ge $(((HYSTERIA_DIALGATE_LIVE_MISSES - 1) * HYSTERIA_DIALGATE_LIVE_EVERY)) ] && echo waited || echo early)" \
	"waited"
chk "3c. and the log names the rule" "$(log_count 'is not running')" "1"

# Exiting at every start: the files are there each time, the object never is.
reset
NOW=1000
seed_hold ""
CONN_OBJECT=1
mkdir -p "$BASE/connectivity"
echo "0123456789abcdef" > "$BASE/connectivity/instance"
seed_rollup unknown
clear_log
passes=0
while [ "$passes" -lt 200 ] && [ "$(held)" = held ]; do
	passes=$((passes + 1))
	hysteria_dialgate_sweep
	NOW=$((NOW + HYSTERIA_DIALGATE_TICK))
done
chk "3d. a daemon that exits at every start releases it the same way" \
	"$(set_log)" "[hyena=1]"

# One absence, then back.
reset
NOW=1000
seed_hold ""
seed_rollup portal
CONN_OBJECT=1
clear_log
hysteria_dialgate_sweep
CONN_OBJECT=0
passes=0
while [ "$passes" -lt 60 ]; do
	passes=$((passes + 1))
	NOW=$((NOW + HYSTERIA_DIALGATE_TICK))
	hysteria_dialgate_sweep
done
chk "3e. a daemon that was only reloading keeps the hold" "$(held)" "held"

# During the boot the question is not asked.
reset
NOW=20
seed_hold ""
CONN_OBJECT=1
clear_log
passes=0
while [ "$passes" -lt 30 ]; do
	passes=$((passes + 1))
	hysteria_dialgate_sweep
	NOW=$((NOW + 1))
done
chk "3f. an absent object during the boot allowance keeps the hold" "$(held)" "held"

# Removed or disabled.
reset
seed_hold ""
CONND=0
clear_log
hysteria_dialgate_sweep
chk "3g. a daemon removed or disabled releases it" "$(set_log)" "[hyena=1]"
chk "3h. and the log names that rule" \
	"$(log_count 'not installed or not enabled')" "1"

# Cannot measure, named and rollup.
reset
OPT_GATE=wan
seed_uplink wan unknown curl_missing
seed_hold wan
clear_log
hysteria_dialgate_sweep
chk "3i. an uplink the daemon cannot probe releases the hold" "$(set_log)" "[hyena=1]"
chk "3j. and the log names the rule and the uplink" \
	"$(log_count 'cannot probe wan')" "1"

reset
seed_rollup unknown no_probe
seed_uplink wan unknown no_probe
seed_hold ""
clear_log
hysteria_dialgate_sweep
chk "3k. and so does a rollup that cannot be measured" "$(set_log)" "[hyena=1]"

# A plain "unknown" holds.
for reason in startup interface_up route_changed; do
	reset
	OPT_GATE=wan
	seed_uplink wan unknown "$reason"
	seed_hold wan
	clear_log
	hysteria_dialgate_sweep
	chk "3l-$reason. 'unknown' for $reason keeps the hold" "$(held)/$(set_log)" "held/"
done

reset
seed_rollup unknown interface_up
seed_uplink wan unknown curl_missing
seed_uplink wwan unknown interface_up
seed_hold ""
clear_log
hysteria_dialgate_sweep
chk "3m. a rollup with one uplink still to be probed keeps the hold" \
	"$(held)/$(set_log)" "held/"

# And an announcement of such a state takes no hold in the first place.
reset
OPT_GATE=wan
seed_uplink wan unknown curl_missing
chk "3n. an announcement the daemon cannot back with a probe takes no hold" \
	"$(hysteria_dialgate_close "$CFG" wan unknown)" "cannot_measure"
chk "3o. and netifd is not spoken to" "$(set_log)" ""

reset
OPT_GATE=wan
seed_uplink wan unknown interface_up
chk "3p. while a plain 'unknown' is held" \
	"$(hysteria_dialgate_close "$CFG" wan unknown; echo "rc=$?")" "rc=0"

# The same verdict arriving while a hold stands. The uplink was "unknown" before
# and is "unknown" now, and only the reason is new, so connectivityd announces it
# as a repeat. No other announcement will come, so this one lifts the hold.
reset
OPT_GATE=wan
seed_uplink wan unknown curl_missing
seed_hold wan
clear_log
do_apply wan unknown
chk "3q. an announcement the daemon cannot back lifts a standing hold" \
	"$(held)/$(set_log)" "free/[hyena=1]"

# And the same for a hold on the rollup, where the reason is the rollup's own.
reset
seed_uplink wan unknown probe_broken
seed_rollup unknown probe_broken
seed_hold ""
clear_log
do_apply wan unknown
chk "3r. and a hold on the rollup when the rollup cannot be measured" \
	"$(held)/$(set_log)" "free/[hyena=1]"

# A plain "unknown" announced against a standing hold changes nothing.
reset
OPT_GATE=wan
seed_uplink wan unknown interface_up
seed_hold wan
clear_log
do_apply wan unknown
chk "3s. while a plain 'unknown' leaves a standing hold alone" \
	"$(held)/$(set_log)" "held/"

# A gate aimed, while a hold stands, at a name that is no interface, no uplink
# of connectivityd's configuration and nothing connectivityd publishes. No
# verdict will ever come for it. netifd starts no handler for an interface that
# is held, so the sweeper is the only thing that can end this hold.
reset
OPT_GATE=wnan
seed_uplink wan portal portal_redirect
seed_rollup portal
seed_hold wan
clear_log
hysteria_dialgate_sweep
chk "3t. a hold whose gate names nothing that can be an uplink is released" \
	"$(held)/$(set_log)" "free/[hyena=1]"
chk "3u. and the log says which name" \
	"$(log_count 'connectivity_gate names .wnan., which .* releasing')" "1"
chk "3v. with the names connectivityd does publish" \
	"$(log_count 'connectivityd publishes: wan$')" "1"

# The same name once the interface section for it exists: it has no verdict
# yet, it can have one, and the hold moves to it.
reset
OPT_GATE=wnan
NET_IFACES="wan wwan wnan"
seed_uplink wan portal portal_redirect
seed_rollup portal
seed_hold wan
clear_log
hysteria_dialgate_sweep
chk "3w. a name that is an interface with no verdict yet keeps the hold" \
	"$(held)/$(set_log)/$(gate_field uplink)" "held//wnan"

# netifd not taking the release leaves the hold recorded and watched.
reset
OPT_GATE=wnan
seed_hold wan
SET_FAILS=1
clear_log
chk "3x. a release netifd refuses is retried on the next pass" \
	"$(hysteria_dialgate_sweep && echo more || echo done)/$(held)/$(gate_field uplink)" \
	"more/held/wan"

# A value that cannot be a name at all.
reset
OPT_GATE='wan;x'
seed_uplink wan portal portal_redirect
seed_rollup portal
seed_hold wan
clear_log
hysteria_dialgate_sweep
chk "3y. a gate value that cannot be an uplink name releases a standing hold" \
	"$(held)/$(set_log)" "free/[hyena=1]"
chk "3z. and the log says that the value cannot be used" \
	"$(log_count 'connectivity_gate is not a value the dial gate can use')" "1"

# --- 4. netifd did not say ------------------------------------------------------

# A status document with no usable "available" field. Dropping the record on it
# would leave the interface unavailable with nothing recorded.
reset
seed_rollup portal
seed_hold ""
IF_AVAILABLE=""
clear_log
chk "4a. an unreadable flag keeps the sweeper watching" \
	"$(hysteria_dialgate_sweep && echo more || echo done)" "more"
chk "4b. and keeps the record" "$(held)" "held"
chk "4c. and says nothing to netifd" "$(set_log)" ""

reset
seed_rollup portal
seed_hold ""
IF_AVAILABLE=1
clear_log
hysteria_dialgate_sweep
chk "4d. netifd saying 'available' does drop the record" "$(held)" "free"

# An interface that is gone from UCI and that netifd would not release. ubus not
# answering is not ubus saying the interface does not exist.
reset
seed_hold ""
IFACES=""
SET_FAILS=1
NETIFD_ANSWERS=0
clear_log
chk "4e. a release that failed while ubus did not answer is retried" \
	"$(hysteria_dialgate_sweep && echo more || echo done)" "more"
chk "4f. with the record kept" "$(held)" "held"

reset
seed_hold ""
IFACES=""
SET_FAILS=1
IF_KNOWN=1
clear_log
hysteria_dialgate_sweep
chk "4g. and kept while netifd still lists the interface" "$(held)" "held"

reset
seed_hold ""
IFACES=""
SET_FAILS=1
IF_KNOWN=0
clear_log
hysteria_dialgate_sweep
chk "4h. only an answer that it is not listed drops the record" "$(held)" "free"

# --- 5. a recycled pid ----------------------------------------------------------
#
# A process killed outright leaves its pid in the lock and in the pid file, and
# the kernel hands that number out again. Whether the number is alive is the
# wrong question; whether it is still the gate is the right one.

reset
command sleep 30 &
other=$!
seed_proc "$other" /usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf
ln -s "$other" "$(hysteria_dialgate_lock)"
chk "5a. a lock whose pid now belongs to another program is broken" \
	"$(hysteria_dialgate_lock_acquire && echo taken || echo refused)" "taken"
hysteria_dialgate_lock_release

reset
seed_gate_proc "$other"
ln -s "$other" "$(hysteria_dialgate_lock)"
chk "5b. a lock whose pid is still the gate is left alone" \
	"$(hysteria_dialgate_lock_acquire && echo taken || echo refused)" "refused"
chk "5c. and still names its owner" \
	"$(readlink "$(hysteria_dialgate_lock)")" "$other"

reset
ln -s 999999 "$(hysteria_dialgate_lock)"
chk "5d. a lock whose pid is gone is broken" \
	"$(hysteria_dialgate_lock_acquire && echo taken || echo refused)" "taken"
hysteria_dialgate_lock_release

# The guard beside the lock, left by a process killed while it was breaking a
# stale lock. In any form, it must not make the stale lock permanent.
reset
ln -s 999999 "$(hysteria_dialgate_lock)"
mkdir "$(hysteria_dialgate_lock).reap"
chk "5e. a leftover guard directory does not stop a stale lock being broken" \
	"$(hysteria_dialgate_lock_acquire && echo taken || echo refused)" "taken"
hysteria_dialgate_lock_release

reset
ln -s 999999 "$(hysteria_dialgate_lock)"
ln -s 999998 "$(hysteria_dialgate_lock).reap"
chk "5f. nor does a leftover guard whose owner is gone" \
	"$(hysteria_dialgate_lock_acquire && echo taken || echo refused)" "taken"
chk "5g. and no debris is left beside the lock" \
	"$(ls "$BASE" | grep -c 'reap')" "0"
hysteria_dialgate_lock_release

reset
ln -s 999999 "$(hysteria_dialgate_lock)"
seed_gate_proc "$other"
ln -s "$other" "$(hysteria_dialgate_lock).reap"
chk "5h. a guard a live gate process holds is respected" \
	"$(hysteria_dialgate_lock_acquire && echo taken || echo refused)" "refused"
chk "5i. and is still that process's" \
	"$(readlink "$(hysteria_dialgate_lock).reap")" "$other"

# The sweeper's pid file.
reset
seed_self
seed_proc "$other" /usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf
echo "$other" > "$(hysteria_dialgate_watchdog_pid)"
watchdog_ensure
wait_new=$(cat "$(hysteria_dialgate_watchdog_pid)")
chk "5j. a pid file naming another program does not count as a sweeper" \
	"$([ "$wait_new" != "$other" ] && echo started || echo skipped)" "started"

reset
seed_self
seed_gate_proc "$other"
echo "$other" > "$(hysteria_dialgate_watchdog_pid)"
watchdog_ensure
chk "5k. a pid file naming a live sweeper starts no second one" \
	"$(cat "$(hysteria_dialgate_watchdog_pid)")" "$other"

reset
seed_proc "$other" /usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf
echo "$other" > "$(hysteria_dialgate_watchdog_pid)"
watchdog_stop
chk "5l. stopping the sweeper does not signal another program" \
	"$(kill -0 "$other" 2>/dev/null && echo alive || echo dead)" "alive"
chk "5m. and the stale pid file is removed" \
	"$([ -e "$(hysteria_dialgate_watchdog_pid)" ] && echo kept || echo gone)" "gone"

reset
seed_gate_proc "$other"
echo "$other" > "$(hysteria_dialgate_watchdog_pid)"
watchdog_stop
wait "$other" 2>/dev/null
chk "5n. while a real sweeper is stopped" \
	"$(kill -0 "$other" 2>/dev/null && echo alive || echo dead)" "dead"

# --- 6. the hotplug file --------------------------------------------------------
#
# Sourced, as hotplug-call sources it, from inside a function so that its
# "return" has something to return from.

reset
cat > "$BASE/gate" <<'EOF'
#!/bin/sh
echo "$*" >> "$(dirname "$0")/gate.called"
EOF
chmod +x "$BASE/gate"
hysteria_dialgate_bin() { echo "$BASE/gate"; }
run_hotplug() {
	ACTION="$1"
	UPLINK="$2"
	CONNECTIVITY="$3"
	# shellcheck disable=SC1090,SC1091
	. "$FILES/hysteria-connectivity-hotplug"
}
gate_called() { cat "$BASE/gate.called" 2>/dev/null; }

run_hotplug change wan portal
wait
chk "6a. an announcement is handed to the gate" "$(gate_called)" "apply wan portal"

rm -f "$BASE/gate.called"
run_hotplug change wan full
wait
chk "6b. including 'full', which is what releases" "$(gate_called)" "apply wan full"

# A repeat is how connectivityd says that it cannot measure an uplink whose
# state was already "unknown", so a repeat is handed over like any other.
rm -f "$BASE/gate.called"
REPEAT=1
run_hotplug change wan unknown
wait
chk "6b2. a repeat announcement is handed to the gate too" \
	"$(gate_called)" "apply wan unknown"
unset REPEAT

rm -f "$BASE/gate.called"
run_hotplug ifup wan portal
wait
chk "6c. another action is ignored" "$(gate_called)" ""

run_hotplug change "" portal
wait
chk "6d. an announcement with no uplink is ignored" "$(gate_called)" ""

run_hotplug change wan ""
wait
chk "6e. and one with no state" "$(gate_called)" ""

hysteria_dialgate_bin() { echo "$BASE/missing"; }
chk "6f. a front end that is not installed is not an error" \
	"$(run_hotplug change wan portal; echo "rc=$?")" "rc=0"

# --- 7. the sweeper's loop and "ensure" -----------------------------------------
#
# Last, because the pass itself is replaced by a counter here. A pass reports
# work for as long as SWEEP_MORE says, and each call is counted in a file so a
# loop run in a subshell can be read back.

hysteria_dialgate_sweep() {
	local n
	n=$(cat "$BASE/sweeps" 2>/dev/null)
	n=$((${n:-0} + 1))
	echo "$n" > "$BASE/sweeps"
	[ "$n" -lt "$SWEEP_MORE" ]
}
sweeps() {
	local n
	n=$(cat "$BASE/sweeps" 2>/dev/null)
	echo "${n:-0}"
}

reset
SWEEP_MORE=3
( do_watchdog )
chk "7a. the sweeper stops when a pass finds nothing left to watch" "$(sweeps)" "3"
chk "7b. and leaves the lock free" \
	"$([ -L "$(hysteria_dialgate_lock)" ] && echo held || echo free)" "free"

reset
SWEEP_MORE=1
echo "$$" > "$(hysteria_dialgate_watchdog_pid)"
( do_watchdog )
chk "7c. it removes a pid file that names it" \
	"$([ -e "$(hysteria_dialgate_watchdog_pid)" ] && echo kept || echo gone)" "gone"

reset
SWEEP_MORE=1
echo 424242 > "$(hysteria_dialgate_watchdog_pid)"
( do_watchdog )
chk "7d. and leaves one that names its successor" \
	"$(cat "$(hysteria_dialgate_watchdog_pid)" 2>/dev/null)" "424242"

# A lock that can never be taken, with nothing held: it gives up and says so.
reset
SWEEP_MORE=1
(
	hysteria_dialgate_lock_acquire() { return 1; }
	do_watchdog
)
chk "7e. with nothing held it gives up on a lock it cannot take" "$(sweeps)" "0"
chk "7f. and says so" "$(log_count 'stopping the sweeper')" "1"

# With something held it must not give up: nothing else would release the hold.
reset
SWEEP_MORE=1
seed_hold ""
(
	hysteria_dialgate_lock_acquire() {
		local n
		n=$(cat "$BASE/locks" 2>/dev/null)
		n=$((${n:-0} + 1))
		echo "$n" > "$BASE/locks"
		[ "$n" -gt 7 ]
	}
	hysteria_dialgate_lock_release() { return 0; }
	do_watchdog
)
chk "7g. with something held it keeps trying past that point" "$(sweeps)" "1"
chk "7h. and says that it is still trying" "$(log_count 'keeps trying')" "1"

# The persistent form does not stop when nothing is held. The subshell is ended
# from the tick, since nothing else ends it.
reset
SWEEP_MORE=1
(
	sleep() {
		local n
		n=$(cat "$BASE/ticks" 2>/dev/null)
		n=$((${n:-0} + 1))
		echo "$n" > "$BASE/ticks"
		[ "$n" -ge $((HYSTERIA_DIALGATE_IDLE_TICKS * 2 + 5)) ] && exit 0
		return 0
	}
	do_watchdog persist
)
chk "7i. a persistent sweeper goes on after a pass with nothing to watch" \
	"$(sweeps)" "3"
chk "7j. making a full pass only once in the idle interval" \
	"$(cat "$BASE/ticks")" "$((HYSTERIA_DIALGATE_IDLE_TICKS * 2 + 5))"
chk "7k. and records itself as the sweeper" \
	"$(cat "$(hysteria_dialgate_watchdog_pid)" 2>/dev/null)" "$$"

# A sweeper that an announcement started is recorded when the persistent one
# starts. Two sweepers would be two writers of one pid file, so the persistent
# one stops the other before it records itself. The other is a real process
# here, seeded in the scratch /proc as a copy of the front end; the status of
# the "wait" says that it was ended by SIGTERM and did not run out.
reset
SWEEP_MORE=1
command sleep 30 &
earlier=$!
seed_gate_proc "$earlier"
echo "$earlier" > "$(hysteria_dialgate_watchdog_pid)"
(
	sleep() { exit 0; }
	do_watchdog persist
)
wait "$earlier"
chk "7k2. a persistent sweeper stops the sweeper recorded before it" "rc=$?" "rc=143"
chk "7k3. and records itself in its place" \
	"$(cat "$(hysteria_dialgate_watchdog_pid)" 2>/dev/null)" "$$"

# A sweeper that is signalled in the middle of a pass, which is what procd does
# on every stop, restart and reload of the hysteria service. The pass is taken
# inside the lock, and the lock must not outlive the process. The pass here
# blocks in "wait" on a real sleep until the signal comes.
reset
SWEEP_MORE=1
(
	hysteria_dialgate_sweep() {
		local blocker
		command sleep 30 > /dev/null 2>&1 &
		blocker=$!
		echo "$blocker" > "$BASE/pass.blocker"
		: > "$BASE/pass.entered"
		wait "$blocker"
		return 1
	}
	do_watchdog
) &
sweeper=$!
tries=0
while [ ! -e "$BASE/pass.entered" ] && [ "$tries" -lt 20 ]; do
	tries=$((tries + 1))
	command sleep 1
done
chk "7k4. a sweeper inside a pass holds the lock" \
	"$(readlink "$(hysteria_dialgate_lock)" 2>/dev/null)" "$$"
kill -TERM "$sweeper" 2>/dev/null
wait "$sweeper"
chk "7k5. a signal in the middle of the pass ends it" "rc=$?" "rc=0"
chk "7k6. and the lock is given back, not left for the next taker to break" \
	"$([ -L "$(hysteria_dialgate_lock)" ] && echo held || echo free)" "free"
kill "$(cat "$BASE/pass.blocker" 2>/dev/null)" 2>/dev/null

# "ensure".
reset
seed_self
do_ensure
wait
chk "7l. ensure starts nothing on a router that holds nothing" "$(self_called)" ""

reset
seed_self
seed_hold ""
do_ensure
wait
chk "7m. ensure starts the sweeper when a hold is recorded and none runs" \
	"$(self_called)" "watchdog"

reset
seed_self
seed_hold ""
seed_gate_proc "$other"
echo "$other" > "$(hysteria_dialgate_watchdog_pid)"
do_ensure
wait
chk "7n. and starts none when one is running" "$(self_called)" ""

kill "$other" 2>/dev/null
wait "$other" 2>/dev/null

exit $fail
