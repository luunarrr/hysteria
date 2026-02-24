#!/bin/sh
# Exercises the two formatters of the link status collector: the command in
# files/hysteria-ppp-status and the rpcd plugin in files/hysteria-rpcd.
#
#   sh openwrt/net/hysteria2-ppp/tests/status-formatters.sh
#
# Runs anywhere with a POSIX shell, and like the other suites it is worth
# running under more than one:
#
#   for sh in dash bash busybox\ sh; do $sh tests/status-formatters.sh; done
#
# Both files are run as they ship. Each sources the collector only when the
# collector is not already there, so this suite sources the source-tree copies
# first and then runs each formatter in a subshell of its own -- the command
# ends in "exit", and neither may leave a function behind for the next case.
#
#   Section 1  the command's exit status, which is what a cron check reads.
#   Section 2  what the command prints for an interface that waits on the
#              connectivity dial gate or is held by it, and for a name nothing
#              is known about.
#   Section 3  the rows of the link table: one link with and without a route
#              pin, two links that both carry, and what each column prints for
#              a thing that a link has none of and for a thing that the
#              document does not say.
#   Section 4  the rpcd plugin: its signature, its list of names, the document
#              for one name, and what it answers to a request that is not an
#              object with a string in it.
#   Section 5  the MTU and IPv6 lines of the command.
#   Section 6  the route pin line of the command.
#   Section 7  a router whose present time cannot be read.
#   Section 8  every document that the suite read is valid JSON.

SELF_DIR=$(dirname "$0")
FILES="$SELF_DIR/../files"

# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-common"
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-statuslib"
# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-dialgatelib"
# The validity check of a document, and the record of each one checked.
# shellcheck disable=SC1090,SC1091
. "$SELF_DIR/json-valid.sh"

TOP=$(mktemp -d) || exit 1
trap 'rm -rf "$TOP"' EXIT
BASE="$TOP/run"
OUT="$TOP/out"
mkdir -p "$OUT"
JSON_LOG="$TOP/json.log"
: > "$JSON_LOG"

# Every path the gate and the route pin use hangs off this one variable, exactly
# as the shipped code reads it. It is never set in production.
HYSTERIA_TEST_RUN_DIR="$BASE"
export HYSTERIA_TEST_RUN_DIR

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

NOW=100000
hysteria_uptime() { echo "$NOW"; }

DEVICE_UP=1
hysteria_status_device_up() { [ "$DEVICE_UP" = 1 ]; }
hysteria_status_device_stat() { return 1; }

# The MTU the kernel has for the device; empty is one that cannot be read.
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

# /proc, as a scratch directory, so that the shipped test of a command line is
# what decides whether a wait record is live.
hysteria_dialgate_proc_dir() { echo "$BASE/proc"; }

# jsonfilter, for the one call the plugin makes: -q -e '@.interface' with the
# request on stdin. It prints what the program prints for the member
# "interface" of an object, by the type of the value: a string without its
# quotes, an integer or a boolean as written, an array in the spaced form that
# json-c writes ("[ "a", 5 ]"), and nothing for null. It prints nothing for a
# request that is not a JSON document, for a document that is not an object
# and for an object without the member, as the program does.
#
# What it does not model fails with status 125 and a line on stderr, so that no
# case can pass on a guess: another call, a string with an escape in it, an
# object as the value, a number that is not an integer, and an array element
# that is not an integer or a string of plain characters. One limit has no
# such guard: the program reads the first document of its input and ignores
# text after it, and the stand-in prints nothing for such a request. The plugin
# gives the program one line, and no case here has text after a document on
# that line.
jsonfilter() {
	local req

	[ "$*" = "-q -e @.interface" ] || {
		echo "jsonfilter stand-in: not the call that the plugin makes: $*" >&2
		return 125
	}
	req=$(cat)
	json_valid "$req" || return 126
	printf '%s' "$req" | awk '
	function ws() {
		while (pos <= n && index(" \t\n\r", substr(s, pos, 1)) > 0)
			pos++
	}
	function not_modelled(what) {
		printf "jsonfilter stand-in: %s is not modelled\n", what > "/dev/stderr"
		exit 125
	}
	function string_end(   c, start) {
		pos++
		start = pos
		while (1) {
			c = substr(s, pos, 1)
			if (c == "\\") {
				pos += 2
				continue
			}
			if (c == "\"")
				break
			pos++
		}
		raw = substr(s, start, pos - start)
		pos++
	}
	function skip_value(   c, depth) {
		c = substr(s, pos, 1)
		if (c == "\"") {
			string_end()
			return
		}
		if (c == "{" || c == "[") {
			depth = 0
			while (1) {
				c = substr(s, pos, 1)
				if (c == "\"") {
					string_end()
					continue
				}
				if (c == "{" || c == "[")
					depth++
				if (c == "}" || c == "]")
					depth--
				pos++
				if (depth == 0)
					return
			}
		}
		while (pos <= n && index(",} \t\n\r", substr(s, pos, 1)) == 0)
			pos++
	}
	function print_value(   c, start, out, first) {
		c = substr(s, pos, 1)
		if (c == "\"") {
			string_end()
			if (index(raw, "\\") > 0)
				not_modelled("a string with an escape")
			print raw
			return
		}
		if (c == "{")
			not_modelled("an object as the value")
		if (c == "[") {
			pos++
			out = "["
			first = 1
			while (1) {
				ws()
				c = substr(s, pos, 1)
				if (c == "]")
					break
				if (c == ",") {
					pos++
					continue
				}
				start = pos
				if (c == "\"") {
					string_end()
					if (raw !~ /^[A-Za-z0-9_ .-]*$/)
						not_modelled("an array element that json-c writes with an escape")
				} else {
					while (index(",] \t\n\r", substr(s, pos, 1)) == 0)
						pos++
					if (substr(s, start, pos - start) !~ /^-?[0-9]+$/)
						not_modelled("an array element that is not a string or an integer")
				}
				out = out (first ? " " : ", ") substr(s, start, pos - start)
				first = 0
			}
			print out " ]"
			return
		}
		start = pos
		while (pos <= n && index(",} \t\n\r", substr(s, pos, 1)) == 0)
			pos++
		c = substr(s, start, pos - start)
		if (c == "null")
			return
		if (c == "true" || c == "false" || c ~ /^-?[0-9]+$/) {
			print c
			return
		}
		not_modelled("a number that is not an integer")
	}
	{
		s = s (NR > 1 ? "\n" : "") $0
	}
	END {
		n = length(s)
		pos = 1
		ws()
		if (substr(s, pos, 1) != "{")
			exit 0
		pos++
		while (1) {
			ws()
			if (substr(s, pos, 1) == "}")
				exit 0
			string_end()
			key = raw
			ws()
			pos++
			ws()
			if (key == "interface") {
				print_value()
				exit 0
			}
			skip_value()
			ws()
			if (substr(s, pos, 1) == ",")
				pos++
		}
	}'
}

CFG=wan
HANDLER=4242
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
	mkdir -p "$BASE"
	DEVICE_UP=1
}

# An interface that has been set up, with the number of servers given.
seed_iface() {
	local name="$1" slots="$2" n=1
	mkdir -p "$(hysteria_claims_dir "$name")"
	{
		echo "ifname=hy-$name"
		echo "multilink=1"
		echo "slots=$slots"
		echo "mtu=1399"
		echo "bundle_mtu=1393"
		echo "bundle=hysteria-$name"
	} > "$(hysteria_meta_file "$name")"
	: > "$(hysteria_gate_file "$name")"
	while [ "$n" -le "$slots" ]; do
		echo "server: 'srv$n.example.com:443'" > "$(hysteria_slot_yaml "$name" "$n")"
		n=$((n + 1))
	done
}

# A slot held by this shell -- a pid that is certainly alive -- carrying traffic.
seed_carrying() {
	local name="$1" n="$2" role="${3:-member}"
	ln -sfn "$$" "$(hysteria_claims_dir "$name")/$n"
	{
		echo "pid=$$"
		echo "role=$role"
		echo "state=running"
		echo "since=$((NOW - 600))"
		echo "joined=1"
		echo "join_by=link-attached"
	} > "$(hysteria_slot_state "$name" "$n")"
	echo "state=up" > "$(hysteria_slot_client "$name" "$n")"
}

seed_hold() {
	local name="$1" uplink="$2" at="$3"
	{
		echo "uplink=$uplink"
		echo "since="
		echo "at=$at"
	} > "$(hysteria_dialgate_file "$name")"
}

seed_wait() {
	local name="$1" uplink="$2" state="$3" since="$4"
	{
		echo "pid=$HANDLER"
		echo "uplink=$uplink"
		echo "state=$state"
		echo "since=$since"
	} > "$(hysteria_dialgate_wait_file "$name")"
	mkdir -p "$BASE/proc/$HANDLER"
	printf '%s\000' /bin/sh ./hysteria.sh hysteria setup "$name" '{"proto":"hysteria"}' \
		> "$BASE/proc/$HANDLER/cmdline"
}

# What the client of a slot publishes about what it carried:
# seed_bytes <interface> <slot> <octets received> <octets sent>.
seed_bytes() {
	{
		echo "pid=$$"
		echo "rx=$3"
		echo "tx=$4"
	} > "$(hysteria_slot_bytes "$1" "$2")"
}

# Why the last attempt of a slot ended:
# seed_lasterr <interface> <slot> <code> <uptime second of the failure>.
seed_lasterr() {
	{
		echo "code=$3"
		echo "at=$4"
	} > "$(hysteria_slot_lasterr "$1" "$2")"
}

# The command, with the arguments given. Its two streams and its exit status
# are what a caller has. The command keeps the documents that it reads to
# itself, so the collector is asked again for each interface that the command
# reported, with the files as the command found them, and each answer goes to
# the validity check.
RC=""
cli() {
	local cli_name cli_doc

	# shellcheck disable=SC1090,SC1091
	( . "$FILES/hysteria-ppp-status" ) > "$OUT/stdout" 2> "$OUT/stderr"
	RC=$?
	for cli_name in ${*:-$(hysteria_status_names)}; do
		cli_doc=$(hysteria_status_one_json "$cli_name") || continue
		json_seen "the document of $cli_name" "$cli_doc"
	done
}
out_line() { sed -n "$1p" "$OUT/stdout"; }
err_text() { tr '\n' ';' < "$OUT/stderr"; }
squeezed() { sed -e 's/  */ /g' -e 's/ $//' "$OUT/stdout"; }

# The plugin, with the arguments rpcd gives it and the request on stdin. What
# it prints goes to the validity check: every answer of the plugin is a
# document.
rpc_run() {
	# shellcheck disable=SC1090,SC1091
	( . "$FILES/hysteria-rpcd" )
}
rpc() {
	json_checked rpc_run "$@"
}

# --- 1. the exit status -------------------------------------------------------

reset
seed_iface "$CFG" 2
seed_carrying "$CFG" 1 holder
seed_carrying "$CFG" 2
cli "$CFG"
chk "1a. up with every server carrying is 0" "$RC" "0"

reset
seed_iface "$CFG" 2
seed_carrying "$CFG" 1 holder
cli "$CFG"
chk "1b. up with a server that is not carrying is 1" "$RC" "1"

reset
seed_iface "$CFG" 2
DEVICE_UP=0
cli "$CFG"
chk "1c. down, with nothing from the dial gate, is 2" "$RC" "2"

reset
seed_hold "$CFG" wan $((NOW - 60))
cli "$CFG"
chk "1d. held by the dial gate is 3" "$RC" "3"

reset
seed_wait "$CFG" wan portal $((NOW - 30))
cli "$CFG"
chk "1e. waiting on the dial gate is 3" "$RC" "3"

reset
cli nothing
chk "1f. a name nothing is known about is 2" "$RC" "2"

reset
cli
chk "1g. nothing to report is 2" "$RC" "2"

reset
cli bad-name
chk "1h. a value that cannot be an interface name is 2" "$RC" "2"

# More than one interface: the status is the first line of the list in the
# command's header that is true of any of them.
reset
seed_iface "$CFG" 1
seed_carrying "$CFG" 1 holder
seed_hold hyena wan $((NOW - 60))
cli
chk "1i. one up and one held is 3" "$RC" "3"
chk "1j. and with no name given both are reported" \
	"$(squeezed | sed -n 's/^\([a-z][a-z]*\) .*/\1/p' | tr '\n' ' ')" "$CFG hyena "

reset
seed_iface "$CFG" 2
seed_carrying "$CFG" 1 holder
seed_hold hyena wan $((NOW - 60))
cli
chk "1k. one short of a server and one held is 3" "$RC" "3"

reset
seed_iface "$CFG" 1
DEVICE_UP=0
seed_hold hyena wan $((NOW - 60))
cli
chk "1l. one down and one held is 2" "$RC" "2"

reset
seed_iface "$CFG" 1
seed_carrying "$CFG" 1 holder
cli "$CFG" nothing
chk "1m. one up and one unknown is 2" "$RC" "2"

# --- 2. what is printed for the dial gate ------------------------------------

reset
seed_hold "$CFG" wan $((NOW - 60))
cli "$CFG"
chk "2a. a hold on a named uplink" "$(out_line 1)" \
	"wan    held down by the dial gate until uplink wan is confirmed working, for 1m 00s"
chk "2b. with nothing on stderr" "$(err_text)" ""

reset
seed_hold "$CFG" "" "soon"
cli "$CFG"
chk "2c. a hold on the rollup, for a time that is not known" "$(out_line 1)" \
	"wan    held down by the dial gate until any uplink is confirmed working, for a time that is not known"

reset
: > "$(hysteria_dialgate_file "$CFG")"
cli "$CFG"
chk "2d. a hold whose record says nothing" "$(out_line 1)" \
	"wan    held down by the dial gate until an uplink that is not known is confirmed working, for a time that is not known"

reset
seed_wait "$CFG" wan portal $((NOW - 30))
cli "$CFG"
chk "2e. a wait on a named uplink, with the verdict last read" "$(out_line 1)" \
	"wan    waiting to dial until uplink wan is confirmed working (last verdict portal), for 30s"

reset
seed_wait "$CFG" "" "" ""
cli "$CFG"
chk "2f. a wait on the rollup with nothing read yet" "$(out_line 1)" \
	"wan    waiting to dial until any uplink is confirmed working (no verdict read yet), for a time that is not known"
chk "2g. a time that is not known is never printed as zero" \
	"$(sed -n 's/.*for 0s.*/zero/p' "$OUT/stdout")" ""

# A wait whose handler is gone is not a wait, and the interface is unknown.
reset
seed_wait "$CFG" wan portal $((NOW - 30))
rm -rf "$BASE/proc"
cli "$CFG"
chk "2h. a record whose handler is gone prints no row" "$(out_line 1)" ""
chk "2i. and the name is said to be unknown" "$(err_text)" \
	"wan: unknown: not set up, and the dial gate has no record of it;"
chk "2j. which is 2" "$RC" "2"

reset
cli
chk "2k. nothing to report is said on stderr" "$(err_text)" \
	"no hysteria interface is set up, waiting on the dial gate or held by it;"
chk "2l. and nothing is printed" "$(out_line 1)" ""

reset
cli bad-name
chk "2m. a value that cannot be a name is said to be one" "$(err_text)" \
	"bad-name: not an interface name;"

# An interface with the last session's meta file whose handler waits to redial:
# the gate row and the table both.
reset
seed_iface "$CFG" 1
DEVICE_UP=0
seed_wait "$CFG" wan limited $((NOW - 5))
cli "$CFG"
chk "2n. a set-up interface that waits prints the gate row first" "$(out_line 1)" \
	"wan    waiting to dial until uplink wan is confirmed working (last verdict limited), for 5s"
chk "2o. and its table after it" \
	"$(squeezed | sed -n 's/^ # server .*/table/p')" "table"
chk "2p. and is 3, not 2" "$RC" "3"

# --- 3. the row for one link --------------------------------------------------

# One server, so that the row is the whole of the links array.
reset
seed_iface "$CFG" 1
seed_carrying "$CFG" 1 holder
printf '%s 203.0.113.7/32 192.0.2.1 eth0\n' "$$" > "$(hysteria_slot_pins "$CFG" 1)"
cli "$CFG"
chk "3a. the interface line" "$(squeezed | sed -n 1p)" \
	"wan hy-wan bundle formed 1/1 links mtu 1393"
chk "3b. the table has a pin column" "$(squeezed | sed -n 2p)" \
	" # server role state for rx tx pin last event"
chk "3c. a pinned link names the device its route leaves by" "$(squeezed | sed -n 3p)" \
	" 1 srv1.example.com:443 holder in bundle 10m 00s - - eth0 -"

reset
seed_iface "$CFG" 1
seed_carrying "$CFG" 1 holder
cli "$CFG"
chk "3d. a link with no pin prints a dash there" "$(squeezed | sed -n 3p)" \
	" 1 srv1.example.com:443 holder in bundle 10m 00s - - - -"

# A ledger whose owner is gone describes a route the sweep has not reached yet.
reset
seed_iface "$CFG" 1
seed_carrying "$CFG" 1 holder
printf '999991 203.0.113.7/32 192.0.2.1 eth0\n' > "$(hysteria_slot_pins "$CFG" 1)"
cli "$CFG"
chk "3e. a pin whose owner is gone is not shown" "$(squeezed | sed -n 3p)" \
	" 1 srv1.example.com:443 holder in bundle 10m 00s - - - -"

# Two servers that both carry. The command splits the links array of the
# document into one line for each link, so each row must hold the values of its
# own link and nothing of the other.
reset
seed_iface "$CFG" 2
seed_carrying "$CFG" 1 holder
seed_carrying "$CFG" 2
seed_bytes "$CFG" 1 1500 2000000
seed_bytes "$CFG" 2 999 0
printf '%s 203.0.113.7/32 192.0.2.1 eth0\n' "$$" > "$(hysteria_slot_pins "$CFG" 1)"
printf '%s 203.0.113.8/32 - eth1\n' "$$" > "$(hysteria_slot_pins "$CFG" 2)"
cli "$CFG"
chk "3f. two links that carry are both counted on the interface line" \
	"$(squeezed | sed -n 1p)" "wan hy-wan bundle formed 2/2 links mtu 1393"
chk "3g. the row of the first link has its own role, bytes and pin" \
	"$(squeezed | sed -n 3p)" \
	" 1 srv1.example.com:443 holder in bundle 10m 00s 1.50 KB 2.00 MB eth0 -"
chk "3h. the row of the second link has its own" "$(squeezed | sed -n 4p)" \
	" 2 srv2.example.com:443 member in bundle 10m 00s 999 B 0 B eth1 -"
chk "3i. and the table has those two rows only" \
	"$(squeezed | sed -n '3,$p' | grep -c .)" "2"

# A server value that holds the characters with which one link ends and the
# next one starts in the document.
reset
seed_iface "$CFG" 2
echo "server: 'a},{b:443'" > "$(hysteria_slot_yaml "$CFG" 1)"
seed_carrying "$CFG" 1 holder
seed_carrying "$CFG" 2
cli "$CFG"
chk "3j. a brace, a comma and a brace in a server value do not end its row" \
	"$(squeezed | sed -n 3p)" " 1 a},{b:443 holder in bundle 10m 00s - - - -"
chk "3k. and the link after it has its own row" "$(squeezed | sed -n 4p)" \
	" 2 srv2.example.com:443 member in bundle 10m 00s - - - -"
chk "3l. two rows" "$(squeezed | sed -n '3,$p' | grep -c .)" "2"

# What each column prints for a thing that the link has none of, and for a
# thing that the document does not say. A link that is not up has no role, no
# time, no bytes and no pin, and each of those is a dash; no event is a dash
# too. A server that the document does not name is not a link without a
# server, so it is said to be not known.
reset
seed_iface "$CFG" 1
cli "$CFG"
chk "3m. a link that is not up: a dash for the role, the time, the bytes, the pin and the event" \
	"$(squeezed | sed -n 3p)" " 1 srv1.example.com:443 - idle - - - - -"

reset
seed_iface "$CFG" 1
rm -f "$(hysteria_slot_yaml "$CFG" 1)"
cli "$CFG"
chk "3n. a server that the document does not name is not known, in words" \
	"$(squeezed | sed -n 3p)" " 1 not known - idle - - - - -"

reset
seed_iface "$CFG" 1
seed_lasterr "$CFG" 1 LNS_UNREACHABLE $((NOW - 120))
cli "$CFG"
chk "3o. an event with its time: the code and how long ago" \
	"$(squeezed | sed -n 3p)" \
	" 1 srv1.example.com:443 - retrying - - - - LNS_UNREACHABLE, 2m 00s ago"

reset
seed_iface "$CFG" 1
seed_lasterr "$CFG" 1 LNS_UNREACHABLE later
cli "$CFG"
chk "3p. an event whose time the document does not carry: the code, and the time is said to be not known" \
	"$(squeezed | sed -n 3p)" \
	" 1 srv1.example.com:443 - retrying - - - - LNS_UNREACHABLE, at a time that is not known"
chk "3q. and no dash stands where that time belongs" \
	"$(grep -c -e ', - ago' "$OUT/stdout")" "0"

# A link that is up and has published no byte figure and has no pin: the dash
# of the byte columns and of the pin column beside a role and a time.
reset
seed_iface "$CFG" 2
seed_carrying "$CFG" 1 holder
seed_carrying "$CFG" 2
seed_bytes "$CFG" 2 0 0
cli "$CFG"
chk "3r. no byte figure is a dash" "$(squeezed | sed -n 3p)" \
	" 1 srv1.example.com:443 holder in bundle 10m 00s - - - -"
chk "3s. and a figure of zero is a zero, not a dash" "$(squeezed | sed -n 4p)" \
	" 2 srv2.example.com:443 member in bundle 10m 00s 0 B 0 B - -"

# --- 4. the rpcd plugin -------------------------------------------------------

chk "4a. the signature rpcd reads" "$(rpc list)" \
	'{ "interfaces": {}, "status": { "interface": "str" } }'

reset
chk "4b. no interface is an empty list" "$(rpc call interfaces)" '{"interfaces":[]}'
chk "4c. and an empty document" "$(rpc call status < /dev/null)" '{"interfaces":[]}'

reset
seed_iface "$CFG" 1
seed_carrying "$CFG" 1 holder
seed_wait hyena wan portal $((NOW - 30))
seed_hold zebra "" $((NOW - 60))
chk "4d. the list names set-up, waiting and held interfaces" \
	"$(rpc call interfaces)" '{"interfaces":["wan","hyena","zebra"]}'

chk "4e. a waiting interface by name" \
	"$(echo '{"interface":"hyena"}' | rpc call status)" \
	'{"interface":"hyena","up":false,"state":"waiting","gate":{"held":false,"follows":"uplink","uplink":"wan","verdict":"portal","for":30}}'
chk "4f. a held interface by name" \
	"$(echo '{"interface":"zebra"}' | rpc call status)" \
	'{"interface":"zebra","up":false,"state":"held","gate":{"held":true,"follows":"any","for":60}}'
chk "4g. a set-up interface by name is the collector's own document" \
	"$(echo '{"interface":"wan"}' | rpc call status)" "$(hysteria_status_json "$CFG")"
chk "4h. a name nothing is known about is unknown, not an error" \
	"$(echo '{"interface":"nothing"}' | rpc call status)" \
	'{"interface":"nothing","state":"unknown"}'
chk "4i. a value that cannot be a name is the empty object" \
	"$(echo '{"interface":"../etc"}' | rpc call status)" '{}'
chk "4j. no name is the whole router" \
	"$(echo '{}' | rpc call status)" "$(hysteria_status_all_json)"
chk "4k. which has one object for each name in the list" \
	"$(echo '{}' | rpc call status | sed -e 's/},{"interface"/}\
{"interface"/g' | grep -c '"interface"')" "3"
chk "4l. a method that does not exist is the empty object" \
	"$(rpc call restart < /dev/null)" '{}'

# Requests whose "interface" is not a string, and requests that are not one
# object on one line. rpcd writes the arguments as one line, so the first line
# is the whole of what the plugin reads. Each answer is a document, and none is
# the document of an interface that the request did not name.
chk "4m. what jsonfilter prints for a number" \
	"$(echo '{"interface":5}' | jsonfilter -q -e '@.interface')" "5"
chk "4n. a number is read as a name, and nothing is known about that name" \
	"$(echo '{"interface":5}' | rpc call status)" '{"interface":"5","state":"unknown"}'
chk "4o. what jsonfilter prints for an array" \
	"$(echo '{"interface":["wan"]}' | jsonfilter -q -e '@.interface')" '[ "wan" ]'
chk "4p. an array cannot be a name: the empty object, and not the interface in it" \
	"$(echo '{"interface":["wan"]}' | rpc call status)" '{}'
chk "4q. null is no name: the whole router" \
	"$(echo '{"interface":null}' | rpc call status)" "$(hysteria_status_all_json)"
chk "4r. a request that is an array and not an object names nothing: the whole router" \
	"$(echo '["wan"]' | rpc call status)" "$(hysteria_status_all_json)"
chk "4s. a name under another member names nothing: the whole router" \
	"$(echo '{"other":{"interface":"hyena"}}' | rpc call status)" "$(hysteria_status_all_json)"
chk "4t. two requests on two lines: the first line is the request" \
	"$(printf '%s\n%s\n' '{"interface":"hyena"}' '{"interface":"zebra"}' | rpc call status)" \
	"$(hysteria_status_one_json hyena)"
chk "4u. one object over two lines is not a request on the first line: the whole router" \
	"$(printf '%s\n%s\n' '{' '"interface":"hyena"}' | rpc call status)" \
	"$(hysteria_status_all_json)"
chk "4v. a request with no line end, as rpcd writes it, is read" \
	"$(printf '%s' '{"interface":"zebra"}' | rpc call status)" \
	"$(hysteria_status_one_json zebra)"

# --- 5. the MTU and IPv6 lines of the command ---------------------------------

# One server that carries, with the meta lines given.
# seed_mtu <1 for a bundle> <link MRU> <configured MRU> [<meta line> ...]
seed_mtu() {
	local ml="$1" mru="$2" conf="$3" l
	shift 3
	reset
	DEVICE_MTU=""
	seed_iface "$CFG" 1
	{
		echo "ifname=hy-$CFG"
		echo "multilink=$ml"
		echo "slots=1"
		echo "mtu=$mru"
		echo "mtu_configured=$conf"
		[ "$ml" != 1 ] || printf 'bundle_mtu=%s\nbundle=hysteria-%s\n' "$((mru - 6))" "$CFG"
		for l in "$@"; do
			echo "$l"
		done
	} > "$(hysteria_meta_file "$CFG")"
	seed_carrying "$CFG" 1 holder
}

# record <mtu> <for> [<path>]: what the client of slot 1 stored.
record() {
	{
		printf 'mtu=%s\nfor=%s\nkey=%s\n' "$1" "$2" \
			"$(hysteria_mtu_key "$(hysteria_slot_yaml "$CFG" 1)")"
		[ -z "$3" ] || printf 'path=%s\n' "$3"
	} > "$(hysteria_slot_mtu "$CFG" 1)"
}

HEADER=" # server role state for rx tx pin last event"

seed_mtu 1 1390 1390
cli "$CFG"
chk "5a. with no IPv6 state on record the table follows the interface line" \
	"$(squeezed | sed -n 2p)" "$HEADER"

seed_mtu 1 1390 1390 ipv6_mtu=ok ipv6_need=1286
cli "$CFG"
chk "5b. the interface line has the interface MTU" "$(squeezed | sed -n 1p)" \
	"wan hy-wan bundle formed 1/1 links mtu 1384"
chk "5c. large enough has a line of its own" "$(squeezed | sed -n 2p)" \
	" IPv6: the MTU is large enough"
chk "5d. and the table follows" "$(squeezed | sed -n 3p)" "$HEADER"

seed_mtu 1 1239 1390 mtu_slot=1 ipv6_mtu=too_small ipv6_need=1286
record 1239 1390
cli "$CFG"
chk "5e. too small by a stored figure names the figures, the slot and the server" \
	"$(squeezed | sed -n 2p)" \
	" IPv6: off for this bring-up, the link MRU 1239 (stored by slot 1, srv1.example.com:443) is below the 1286 that IPv6 needs"
chk "5f. the interface line has the MTU in use, not a raised one" \
	"$(squeezed | sed -n 1p)" "wan hy-wan bundle formed 1/1 links mtu 1233"
chk "5g. too small for IPv6 is not a failure of the interface" "$RC" "0"

seed_mtu 0 1270 1270 ipv6_mtu=too_small ipv6_need=1280
cli "$CFG"
chk "5h. too small as configured says so" "$(squeezed | sed -n 2p)" \
	" IPv6: off for this bring-up, the configured link MRU 1270 is below the 1280 that IPv6 needs"

seed_mtu 0 1390 1390 ipv6_mtu=off ipv6_need=1280
cli "$CFG"
chk "5i. turned off by the operator says that" "$(squeezed | sed -n 2p)" \
	" IPv6: turned off in the configuration of this interface"

seed_mtu 1 1390 1390 ipv6_mtu=ok ipv6_need=1286
DEVICE_MTU=1270
cli "$CFG"
chk "5j. a device MTU the far end lowered below 1280" "$(squeezed | sed -n 2p)" \
	" IPv6: cannot run, the far end lowered the interface MTU to 1270 and IPv6 needs 1280"
DEVICE_MTU=""

# A figure stored since setup, and the path figure of the link.
seed_mtu 0 1390 1390 ipv6_mtu=ok ipv6_need=1280
record 1286 1390 1239
cli "$CFG"
chk "5k. a stored MTU that is not in use says how to apply it" "$(squeezed | sed -n 3p)" \
	" mtu 1286 is stored for the next bring-up (now 1390); \"ifup wan\" applies it"
chk "5l. the table follows" "$(squeezed | sed -n 4p)" "$HEADER"
chk "5m. and after the row, what the path does to large frames" "$(squeezed | sed -n 6p)" \
	" slot 1: PPP frames above 1239 octets are sent as fragments"
chk "5n. a stored MTU does not change the exit status" "$RC" "0"

seed_mtu 0 1390 1390 ipv6_mtu=ok ipv6_need=1280
record 1390 1390
cli "$CFG"
chk "5o. a record equal to the MTU in use prints no such line" \
	"$(squeezed | grep -c -e 'is stored for the next bring-up' -e 'sent as fragments')" "0"

# The plugin gives the same document, with the fields a page reads.
seed_mtu 1 1239 1390 mtu_slot=1 ipv6_mtu=too_small ipv6_need=1286
record 1239 1390
doc=$(printf '{"interface":"%s"}\n' "$CFG" | rpc call status)
case "$doc" in
*'"mtu":1233,"link_mru":1239,"mtu_slot":1,"mtu_server":"srv1.example.com:443","ipv6":"mtu_too_small","ipv6_cause":"slot","ipv6_need":1286,'*)
	chk "5p. the plugin's document has the MTU and IPv6 fields in this form" same same
	;;
*)
	chk "5p. the plugin's document has the MTU and IPv6 fields in this form" "$doc" \
		'..."mtu":1233,"link_mru":1239,"mtu_slot":1,"mtu_server":"srv1.example.com:443","ipv6":"mtu_too_small","ipv6_cause":"slot","ipv6_need":1286,...'
	;;
esac

# --- 6. the route pin line of the command -------------------------------------

# Setup records in the meta file whether it gave the clients a route pin. The
# command says so only when the configuration turns the pin off. A pin that is
# on needs no line, and a setting that is not on record is not known, so
# neither prints one.

seed_mtu 1 1390 1390 route_pin=0
cli "$CFG"
chk "6a. a pin that the configuration turns off has a line under the interface line" \
	"$(out_line 2)" "  Route pin: off in the configuration of this interface"
chk "6b. and the table follows" "$(squeezed | sed -n 3p)" "$HEADER"
chk "6c. a pin that is off is not a failure of the interface" "$RC" "0"
case "$(printf '{"interface":"%s"}\n' "$CFG" | rpc call status)" in
*',"route_pin":false,'*) chk "6d. and the plugin's document says false" same same ;;
*) chk "6d. and the plugin's document says false" "no route_pin false" '"route_pin":false' ;;
esac

seed_mtu 1 1390 1390 route_pin=0 ipv6_mtu=ok ipv6_need=1286
cli "$CFG"
chk "6e. the line is before the IPv6 line" \
	"$(squeezed | sed -n '2,3p' | tr '\n' ';')" \
	" Route pin: off in the configuration of this interface; IPv6: the MTU is large enough;"

seed_mtu 1 1390 1390 route_pin=1
cli "$CFG"
chk "6f. a pin that is on has no line" "$(grep -c 'Route pin' "$OUT/stdout")" "0"
chk "6g. and the table follows the interface line" "$(squeezed | sed -n 2p)" "$HEADER"

seed_mtu 1 1390 1390
cli "$CFG"
chk "6h. with no setting on record there is no line" \
	"$(grep -c 'Route pin' "$OUT/stdout")" "0"
chk "6i. and the table follows the interface line" "$(squeezed | sed -n 2p)" "$HEADER"

seed_mtu 1 1390 1390 route_pin=yes
cli "$CFG"
chk "6j. a value that is not 1 or 0 is no setting: no line" \
	"$(grep -c 'Route pin' "$OUT/stdout")" "0"

# The line is read from the key with its value. A string value that holds the
# same characters is escaped in the document and is not that key.
seed_mtu 1 1390 1390 'bundle=x"route_pin":false'
cli "$CFG"
chk "6k. a bundle name with the text of the key in it prints no line" \
	"$(grep -c 'Route pin' "$OUT/stdout")" "0"
chk "6l. and the table is still there" "$(squeezed | sed -n 2p)" "$HEADER"

# --- 7. a router whose present time cannot be read -----------------------------

# hysteria_uptime fails when the uptime of the router cannot be read. No
# duration can then be worked out: the command says that a time is not known
# and prints no duration of zero.
reset
seed_iface "$CFG" 2
seed_carrying "$CFG" 1 holder
seed_lasterr "$CFG" 2 LNS_UNREACHABLE $((NOW - 120))
seed_hold hyena wan $((NOW - 60))
seed_wait zebra wan portal $((NOW - 30))
hysteria_uptime() { return 1; }
cli
chk "7a. an event is reported with a time that is not known" \
	"$(squeezed | sed -n 4p)" \
	" 2 srv2.example.com:443 - retrying - - - - LNS_UNREACHABLE, at a time that is not known"
chk "7b. a wait is reported for a time that is not known" \
	"$(squeezed | grep '^zebra ')" \
	"zebra waiting to dial until uplink wan is confirmed working (last verdict portal), for a time that is not known"
chk "7c. a hold is reported for a time that is not known" \
	"$(squeezed | grep '^hyena ')" \
	"hyena held down by the dial gate until uplink wan is confirmed working, for a time that is not known"
chk "7d. no duration of zero is printed" \
	"$(grep -c -e '[^0-9]0s' "$OUT/stdout")" "0"
chk "7e. the exit status does not depend on the time" "$RC" "3"
chk "7f. the plugin's document of the wait has no duration" \
	"$(echo '{"interface":"zebra"}' | rpc call status)" \
	'{"interface":"zebra","up":false,"state":"waiting","gate":{"held":false,"follows":"uplink","uplink":"wan","verdict":"portal"}}'
chk "7g. and the document of the hold has none" \
	"$(echo '{"interface":"hyena"}' | rpc call status)" \
	'{"interface":"hyena","up":false,"state":"held","gate":{"held":true,"follows":"uplink","uplink":"wan"}}'
case "$(echo '{"interface":"wan"}' | rpc call status)" in
*'"for":'* | *'"ago":'*)
	chk "7h. the document of the set-up interface has no duration and no age" \
		"a for or an ago" "neither"
	;;
*'"last_error":{"code":"LNS_UNREACHABLE"}'*)
	chk "7h. the document of the set-up interface has no duration and no age" same same
	;;
*)
	chk "7h. the document of the set-up interface has no duration and no age" \
		"no last_error with the code alone" '"last_error":{"code":"LNS_UNREACHABLE"}'
	;;
esac
hysteria_uptime() { echo "$NOW"; }

# --- 8. every document is valid JSON ------------------------------------------

json_report 8

exit $fail
