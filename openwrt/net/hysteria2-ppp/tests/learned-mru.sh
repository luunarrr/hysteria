#!/bin/sh
# Exercises the learned-MTU reader in files/hysteria-ppp-common: the key of a
# client configuration, the rule that decides what link MRU pppd is started
# with, and the sweep that removes the records of another configuration.
#
#   sh openwrt/net/hysteria2-ppp/tests/learned-mru.sh
#
# Runs anywhere with a POSIX shell, and is worth running under more than one:
#
#   for sh in dash bash busybox\ sh; do $sh tests/learned-mru.sh; done
#
# pppd is the parent of the client, its MRU came off a command line built
# before the client existed, and nothing the client learns can reach it in that
# session. So the client records the figure in a file and the next bring-up
# reads it here. Every rule below exists because getting it wrong is silent:
# pppd comes up either way, and the only symptom is full-size packets that
# disappear, or an interface that stays narrow for no reason anyone can see.
#
#   Section 1  the key that binds a record to one client configuration.
#   Section 2  which records the reader accepts: key, "for" and range.
#   Section 3  the minimum over the slots, and the slot that gave it.
#   Section 4  slots are named exactly, and never found with a pattern.
#   Section 5  the path line, which takes no part in the decision.
#   Section 6  input that is not a number.
#   Section 7  the sweep, what it removes and what it says.

SELF_DIR=$(dirname "$0")
# shellcheck disable=SC1090,SC1091
. "$SELF_DIR/../files/hysteria-ppp-common"

HYSTERIA_TEST_RUN_DIR=$(mktemp -d) || exit 1
export HYSTERIA_TEST_RUN_DIR
trap 'rm -rf "$HYSTERIA_TEST_RUN_DIR"' EXIT
DIR="$HYSTERIA_TEST_RUN_DIR"

# The slot YAML, in the scratch directory with the records.
hysteria_slot_yaml() { echo "$DIR/hysteria-$1-$2.yaml"; }

# The key is made with md5sum, which a router always has. A development machine
# can lack the command, so it is replaced there by one that gives a digest of
# the same kind: hexadecimal, and another one for other content.
if ! command -v md5sum >/dev/null 2>&1; then
	if command -v md5 >/dev/null 2>&1; then
		md5sum() { md5 -q; }
	else
		md5sum() { cksum | awk '{ printf "%08x%08x\n", $1, $2 }'; }
	fi
fi

# What the sweep says, one line for each call, in place of syslog.
LOG="$DIR/log"
hysteria_mtu_log() { printf '%s|%s\n' "$1" "$2" >> "$LOG"; }
log_lines() {
	[ -f "$LOG" ] || {
		echo 0
		return
	}
	grep -c '' "$LOG"
}
log_has() {
	[ -f "$LOG" ] && grep -q -F "$1" "$LOG"
}

CFG=t
FAILED=0

check() {
	_desc="$1" _want="$2" _got="$3"
	if [ "$_got" = "$_want" ]; then
		echo "ok   - $_desc (got '$_got')"
	else
		echo "FAIL - $_desc: want '$_want', got '$_got'"
		FAILED=$((FAILED + 1))
	fi
}

# check_status <description> <wanted status> <command ...>
check_status() {
	_sdesc="$1" _swant="$2"
	shift 2
	"$@" >/dev/null 2>&1
	check "$_sdesc" "$_swant" "$?"
}

reset() {
	rm -f "$DIR"/hysteria-* "$LOG"
}

# write_yaml <interface> <slot> <server>
write_yaml() {
	printf "server: '%s'\nppp:\n  mode: nospawn\n  mtu: 1390\n" "$3" \
		> "$(hysteria_slot_yaml "$1" "$2")"
}

# key_of <interface> <slot>
key_of() {
	hysteria_mtu_key "$(hysteria_slot_yaml "$1" "$2")"
}

# write_mtu <interface> <slot> <mtu> <for> <key> [<path>]
write_mtu() {
	{
		printf 'mtu=%s\nfor=%s\n' "$3" "$4"
		[ -z "$5" ] || printf 'key=%s\n' "$5"
		[ -z "$6" ] || printf 'path=%s\n' "$6"
	} > "$(hysteria_slot_mtu "$1" "$2")"
}

# good <slot> <mtu> [<path>]: a record that belongs to the present
# configuration of interface t, measured against 1390.
good() {
	write_mtu "$CFG" "$1" "$2" 1390 "$(key_of "$CFG" "$1")" "$3"
}

# seed: three servers for interface t.
seed() {
	reset
	write_yaml "$CFG" 1 192.0.2.1:443
	write_yaml "$CFG" 2 192.0.2.2:443
	write_yaml "$CFG" 3 '[2001:db8::3]:443'
}

# learn <configured> <slot count> [<yaml>]: the reader, in this shell, because
# its answer is in variables.
learn() {
	hysteria_learned_mru "$CFG" "$@"
	LEARN_RC=$?
}

present() {
	if [ -e "$1" ]; then echo present; else echo absent; fi
}

# --- 1. the key ---------------------------------------------------------------

seed
K1=$(key_of "$CFG" 1)
check "1a. the key is 16 characters" 16 "${#K1}"
case "$K1" in
*[!0-9a-f]*) check "1b. of lower-case hexadecimal" "hex" "other" ;;
*) check "1b. of lower-case hexadecimal" "hex" "hex" ;;
esac
check "1c. the same file gives the same key" "$K1" "$(key_of "$CFG" 1)"
if [ "$K1" = "$(key_of "$CFG" 2)" ]; then
	check "1d. another server gives another key" "different" "same"
else
	check "1d. another server gives another key" "different" "different"
fi
check "1e. a file that cannot be read gives no key" "" \
	"$(hysteria_mtu_key "$DIR/none.yaml" 2>&1)"
check_status "1f. and fails" 1 hysteria_mtu_key "$DIR/none.yaml"
: > "$DIR/empty.yaml"
check "1g. an empty file has a key too" 16 \
	"$(hysteria_mtu_key "$DIR/empty.yaml" | tr -d '\n' | wc -c | tr -d ' ')"

# A digest that is not hexadecimal, or is short, is no key.
(
	md5sum() { echo "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ  -"; }
	check_status "1h. a digest that is not hexadecimal gives no key" 1 \
		hysteria_mtu_key "$(hysteria_slot_yaml "$CFG" 1)"
	md5sum() { echo "abc"; }
	check_status "1i. nor does a short one" 1 \
		hysteria_mtu_key "$(hysteria_slot_yaml "$CFG" 1)"
	exit "$FAILED"
)
FAILED=$?

# --- 2. which records are accepted -------------------------------------------

seed
learn 1390 3
check "2a. no record: the configured MRU" 1390 "$HYSTERIA_LEARNED_MRU"
check "2b. and no slot restricts" "" "$HYSTERIA_LEARNED_SLOT"
check "2c. with status 0" 0 "$LEARN_RC"

seed; good 1 1239
learn 1390 3
check "2d. a record with the key of the slot is applied" 1239 "$HYSTERIA_LEARNED_MRU"
check "2e. and its slot is named" 1 "$HYSTERIA_LEARNED_SLOT"

seed; good 1 1390
learn 1390 3
check "2f. a figure equal to the configured MRU is accepted" 1390 "$HYSTERIA_LEARNED_MRU"
check "2g. and restricts nothing, so no slot is named" "" "$HYSTERIA_LEARNED_SLOT"

seed; write_mtu "$CFG" 1 1239 1390 ""
learn 1390 3
check "2h. a record with no key is not applied" 1390 "$HYSTERIA_LEARNED_MRU"
check "2i. the reader leaves it where it is" present \
	"$(present "$(hysteria_slot_mtu "$CFG" 1)")"

seed; write_mtu "$CFG" 1 1239 1390 0123456789abcdef
learn 1390 3
check "2j. a record with another key is not applied" 1390 "$HYSTERIA_LEARNED_MRU"

seed; write_mtu "$CFG" 1 1239 1390 "$(key_of "$CFG" 2)"
learn 1390 3
check "2k. nor one with the key of another slot" 1390 "$HYSTERIA_LEARNED_MRU"

# The operator lowered the configured MRU. The record measured something else
# and is not combined with the new ceiling.
seed; good 1 1239
learn 1300 3
check "2l. a record measured against another MRU is not applied" 1300 "$HYSTERIA_LEARNED_MRU"

seed; good 1 1450
learn 1390 3
check "2m. a figure above the configured MRU is refused" 1390 "$HYSTERIA_LEARNED_MRU"
check "2n. and names no slot" "" "$HYSTERIA_LEARNED_SLOT"

seed; good 1 575
learn 1390 3
check "2o. 575 is below what PPP allows" 1390 "$HYSTERIA_LEARNED_MRU"

seed; good 1 576
learn 1390 3
check "2p. 576 is the smallest figure accepted" 576 "$HYSTERIA_LEARNED_MRU"

seed; good 1 1389
learn 1390 3
check "2q. one below the configured MRU is applied" 1389 "$HYSTERIA_LEARNED_MRU"

# The YAML of the slot is gone, so there is no key to compare with.
seed; good 1 1239
rm -f "$(hysteria_slot_yaml "$CFG" 1)"
learn 1390 3
check "2r. a slot whose YAML cannot be read is not applied" 1390 "$HYSTERIA_LEARNED_MRU"

# An interface whose client configuration is the operator's own file: the key
# is the key of that file.
reset
printf "server: '192.0.2.9:443'\n" > "$DIR/own.yaml"
write_mtu "$CFG" 1 1239 1390 "$(hysteria_mtu_key "$DIR/own.yaml")"
learn 1390 1 "$DIR/own.yaml"
check "2s. the key of the file given is the one that counts" 1239 "$HYSTERIA_LEARNED_MRU"
learn 1390 1
check "2t. and without the file the record has no slot YAML to match" 1390 "$HYSTERIA_LEARNED_MRU"

# --- 3. the minimum, and its slot ---------------------------------------------

# A bundle's links can reach their servers by different paths while pppd gives
# them all one MRU, so the narrowest is the only figure every link can carry.
seed; good 1 1350; good 2 1239; good 3 1301
learn 1390 3
check "3a. the narrowest record wins" 1239 "$HYSTERIA_LEARNED_MRU"
check "3b. and its slot is the one named" 2 "$HYSTERIA_LEARNED_SLOT"

seed; good 1 1300; good 2 1300
learn 1390 3
check "3c. of two equal figures the first slot is named" 1 "$HYSTERIA_LEARNED_SLOT"

# One record of another configuration must not narrow the others.
seed; write_mtu "$CFG" 1 1239 1200 "$(key_of "$CFG" 1)"; good 2 1350
learn 1390 3
check "3d. a record against another MRU does not narrow the bundle" 1350 "$HYSTERIA_LEARNED_MRU"
check "3e. and the slot named is the one that counts" 2 "$HYSTERIA_LEARNED_SLOT"

seed; good 1 1350; good 2 1390
learn 1390 3
check "3f. a wide record does not undo a narrow one" 1350 "$HYSTERIA_LEARNED_MRU"

# The variables are set again at each call.
seed; good 2 1239
learn 1390 3
seed
learn 1390 3
check "3g. the slot of an earlier call does not stay" "" "$HYSTERIA_LEARNED_SLOT"
check "3h. nor does its figure" 1390 "$HYSTERIA_LEARNED_MRU"

# --- 4. exact names ------------------------------------------------------------

seed; good 3 1239
learn 1390 2
check "4a. a slot above the slot count is not read" 1390 "$HYSTERIA_LEARNED_MRU"
learn 1390 3
check "4b. and is read when the count includes it" 1239 "$HYSTERIA_LEARNED_MRU"

# An interface whose name is this one's name and a "-". A pattern over
# "hysteria-t-*" matches its files. Its record carries the key of slot 1 of
# interface t, so nothing but the name keeps it out.
seed
write_yaml t-x 1 192.0.2.1:443
write_mtu t-x 1 1239 1390 "$(key_of "$CFG" 1)"
learn 1390 3
check "4c. the record of interface t-x is not read for interface t" 1390 "$HYSTERIA_LEARNED_MRU"

seed
write_yaml other 1 192.0.2.1:443
write_mtu other 1 1239 1390 "$(key_of other 1)"
learn 1390 3
check "4d. nor is the record of an unrelated interface" 1390 "$HYSTERIA_LEARNED_MRU"

# A file that only a pattern could find: it has no slot number.
seed
printf 'mtu=1239\nfor=1390\nkey=%s\n' "$(key_of "$CFG" 1)" > "$DIR/hysteria-$CFG-x.mtu"
learn 1390 3
check "4e. a name with no slot number is not read" 1390 "$HYSTERIA_LEARNED_MRU"

# --- 5. the path line ----------------------------------------------------------

# With both ends able to send fragments the figure for pppd is above the
# measured one, and the measured one is in "path".
seed; good 1 1286 1239
learn 1390 3
check "5a. the decision is the mtu line, not the path line" 1286 "$HYSTERIA_LEARNED_MRU"
check "5b. the path figure is kept for the status reader" " 1=1239" "$HYSTERIA_LEARNED_PATHS"

seed; good 1 1286 1239; good 3 1300 1250
learn 1390 3
check "5c. one path figure for each slot that has one" " 1=1239 3=1250" "$HYSTERIA_LEARNED_PATHS"

seed; good 1 1286
learn 1390 3
check "5d. a record with no path line has no path figure" "" "$HYSTERIA_LEARNED_PATHS"

seed; good 1 1286 1286
learn 1390 3
check "5e. a path figure that is not below the mtu is not kept" "" "$HYSTERIA_LEARNED_PATHS"

seed; good 1 1286 banana
learn 1390 3
check "5f. a path line that is not a number is not kept" "" "$HYSTERIA_LEARNED_PATHS"
check "5g. and the record is still applied" 1286 "$HYSTERIA_LEARNED_MRU"

# A path figure does not make a refused record count.
seed; write_mtu "$CFG" 1 1286 1390 0123456789abcdef 1239
learn 1390 3
check "5h. a record with another key gives no path figure" "" "$HYSTERIA_LEARNED_PATHS"

# A key this reader does not know is ignored.
seed
{
	printf 'mtu=1300\nfor=1390\nkey=%s\n' "$(key_of "$CFG" 1)"
	printf 'later=1\n'
} > "$(hysteria_slot_mtu "$CFG" 1)"
learn 1390 3
check "5i. a line with an unknown key is ignored" 1300 "$HYSTERIA_LEARNED_MRU"

# --- 6. input that is not a number --------------------------------------------

seed; good 1 banana
learn 1390 3
check "6a. a figure that is not a number is refused" 1390 "$HYSTERIA_LEARNED_MRU"

seed; good 1 ""
learn 1390 3
check "6b. an empty figure is refused" 1390 "$HYSTERIA_LEARNED_MRU"

seed; good 1 01300
learn 1390 3
check "6c. a figure with a leading zero is refused" 1390 "$HYSTERIA_LEARNED_MRU"

seed; good 1 123456789012345678901234567890
learn 1390 3
check "6d. a figure too long to compare is refused" 1390 "$HYSTERIA_LEARNED_MRU"

seed; write_mtu "$CFG" 1 1239 banana "$(key_of "$CFG" 1)"
learn 1390 3
check "6e. a 'for' that is not a number is refused" 1390 "$HYSTERIA_LEARNED_MRU"

seed; good 1 1239
learn "" 3
check "6f. no configured MRU gives no answer" "" "$HYSTERIA_LEARNED_MRU"
check "6g. and status 1" 1 "$LEARN_RC"
learn banana 3
check "6h. a configured MRU that is not a number gives no answer" "" "$HYSTERIA_LEARNED_MRU"
check "6i. and status 1" 1 "$LEARN_RC"
learn 1390 ""
check "6j. no slot count gives no answer" "" "$HYSTERIA_LEARNED_MRU"
check "6k. and status 1" 1 "$LEARN_RC"
learn 1390 x
check "6l. a slot count that is not a number gives no answer" "" "$HYSTERIA_LEARNED_MRU"

# --- 7. the sweep --------------------------------------------------------------

# One record that belongs, and one of each kind that does not.
seed
good 1 1239
hysteria_mtu_sweep "$CFG" 1390 3
check "7a. a record of this configuration stays" present \
	"$(present "$(hysteria_slot_mtu "$CFG" 1)")"
check "7b. and the sweep says nothing" 0 "$(log_lines)"

seed
write_mtu "$CFG" 1 1239 1390 ""
: > "$(hysteria_slot_mtu "$CFG" 1).tmp"
hysteria_mtu_sweep "$CFG" 1390 3
check "7c. a record with no key is removed" absent \
	"$(present "$(hysteria_slot_mtu "$CFG" 1)")"
check "7d. with the temporary file beside it" absent \
	"$(present "$(hysteria_slot_mtu "$CFG" 1).tmp")"
check "7e. in one line" 1 "$(log_lines)"
if log_has "notice|$CFG: the stored link MRU of slot 1 is discarded: it has no key"; then
	check "7f. at notice, with the slot and the reason" said said
else
	check "7f. at notice, with the slot and the reason" said "$(cat "$LOG" 2>/dev/null)"
fi

seed
write_mtu "$CFG" 2 1239 1390 0123456789abcdef
hysteria_mtu_sweep "$CFG" 1390 3
check "7g. a record with another key is removed" absent \
	"$(present "$(hysteria_slot_mtu "$CFG" 2)")"
if log_has "slot 2 is discarded: it was written for another client configuration"; then
	check "7h. and the reason is the configuration" said said
else
	check "7h. and the reason is the configuration" said "$(cat "$LOG" 2>/dev/null)"
fi

seed
write_mtu "$CFG" 1 1239 1300 "$(key_of "$CFG" 1)"
hysteria_mtu_sweep "$CFG" 1390 3
check "7i. a record measured against another MRU is removed" absent \
	"$(present "$(hysteria_slot_mtu "$CFG" 1)")"
if log_has "slot 1 is discarded: it was not measured against the configured MRU 1390"; then
	check "7j. and the reason names the configured MRU" said said
else
	check "7j. and the reason names the configured MRU" said "$(cat "$LOG" 2>/dev/null)"
fi

seed
good 3 1239
rm -f "$(hysteria_slot_yaml "$CFG" 3)"
hysteria_mtu_sweep "$CFG" 1390 3
check "7k. a record whose slot YAML cannot be read is removed" absent \
	"$(present "$(hysteria_slot_mtu "$CFG" 3)")"
if log_has "slot 3 is discarded: the client configuration of the slot cannot be read"; then
	check "7l. and the reason is the YAML" said said
else
	check "7l. and the reason is the YAML" said "$(cat "$LOG" 2>/dev/null)"
fi

# The configuration has two servers now and had more before.
seed
good 1 1300
good 3 1239
write_mtu "$CFG" 16 1239 1390 0123456789abcdef
: > "$(hysteria_slot_mtu "$CFG" 9).tmp"
hysteria_mtu_sweep "$CFG" 1390 2
check "7m. a record of a slot above the slot count is removed" absent \
	"$(present "$(hysteria_slot_mtu "$CFG" 3)")"
check "7n. up to the last slot an interface can have" absent \
	"$(present "$(hysteria_slot_mtu "$CFG" 16)")"
check "7o. a temporary file alone goes without a line" absent \
	"$(present "$(hysteria_slot_mtu "$CFG" 9).tmp")"
check "7p. the record of a configured slot stays" present \
	"$(present "$(hysteria_slot_mtu "$CFG" 1)")"
check "7q. one line for each record removed" 2 "$(log_lines)"
if log_has "slot 3 is discarded: the slot is not configured"; then
	check "7r. and the reason is the slot" said said
else
	check "7r. and the reason is the slot" said "$(cat "$LOG" 2>/dev/null)"
fi

# A record that belongs to the configuration and has a figure that cannot be
# used stays: the next session of the slot writes it again.
seed
good 1 1450
: > "$(hysteria_slot_mtu "$CFG" 1).tmp"
hysteria_mtu_sweep "$CFG" 1390 3
check "7s. a record with a figure out of range stays" present \
	"$(present "$(hysteria_slot_mtu "$CFG" 1)")"
check "7t. and so does the temporary file of a record that stays" present \
	"$(present "$(hysteria_slot_mtu "$CFG" 1).tmp")"
check "7u. with no line" 0 "$(log_lines)"

# The files of an interface whose name starts with this one's.
seed
write_yaml t-x 1 192.0.2.1:443
write_mtu t-x 1 1239 1390 "$(key_of t-x 1)"
write_mtu t-x 2 1239 1390 ""
hysteria_mtu_sweep "$CFG" 1390 3
check "7v. the sweep of interface t keeps a record of interface t-x" present \
	"$(present "$(hysteria_slot_mtu t-x 1)")"
check "7w. also one that the sweep of t-x would remove" present \
	"$(present "$(hysteria_slot_mtu t-x 2)")"
check "7x. and says nothing about them" 0 "$(log_lines)"

# The operator's own file as the client configuration.
reset
printf "server: '192.0.2.9:443'\n" > "$DIR/own.yaml"
write_mtu "$CFG" 1 1239 1390 "$(hysteria_mtu_key "$DIR/own.yaml")"
hysteria_mtu_sweep "$CFG" 1390 1 "$DIR/own.yaml"
check "7y. a record with the key of the operator's file stays" present \
	"$(present "$(hysteria_slot_mtu "$CFG" 1)")"
printf "server: '192.0.2.10:443'\n" > "$DIR/own.yaml"
hysteria_mtu_sweep "$CFG" 1390 1 "$DIR/own.yaml"
check "7z. and goes when that file has changed" absent \
	"$(present "$(hysteria_slot_mtu "$CFG" 1)")"

# The order setup uses: the sweep, then the reader.
seed
write_mtu "$CFG" 1 1239 1390 0123456789abcdef
good 2 1350
hysteria_mtu_sweep "$CFG" 1390 3
learn 1390 3
check "7aa. after the sweep the reader gives the figure that belongs" 1350 "$HYSTERIA_LEARNED_MRU"
check "7ab. and its slot" 2 "$HYSTERIA_LEARNED_SLOT"

check_status "7ac. a slot count that is not a number sweeps nothing and fails" 1 \
	hysteria_mtu_sweep "$CFG" 1390 x

if [ "$FAILED" -gt 0 ]; then
	echo "$FAILED test(s) failed"
	exit 1
fi
echo "all tests passed"
