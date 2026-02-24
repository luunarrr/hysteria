#!/bin/sh
# A check that a text is one valid JSON document, for the suites that read the
# documents of the link status collector, and the cases that prove the check.
#
#   sh openwrt/net/hysteria2-ppp/tests/json-valid.sh
#
# tests/status.sh and tests/status-formatters.sh source this file for the four
# functions below. Run by itself, as the CI job runs every file of this
# directory, it runs the cases at the end of the file: a check that accepts
# every text would make the two suites pass on a document that no parser reads.
#
# The check is an awk program, because awk is in BusyBox and on every machine
# that runs the suites, and a JSON parser is on neither for certain.

# json_valid <text> succeeds when the text is exactly one JSON document by the
# grammar of RFC 8259, with nothing but white space around it.
#
# It refuses one thing that the grammar allows: a name that is twice in one
# object. A reader keeps one of the two values, so such a document says
# something else than its text.
json_valid() {
	printf '%s' "$1" | awk '
	function j_ws() {
		while (pos <= n && index(" \t\n\r", substr(s, pos, 1)) > 0)
			pos++
	}
	function j_str(   c, start) {
		if (substr(s, pos, 1) != "\"")
			return 0
		pos++
		start = pos
		while (pos <= n) {
			c = substr(s, pos, 1)
			if (c == "\"") {
				last = substr(s, start, pos - start)
				pos++
				return 1
			}
			if (c == "\\") {
				c = substr(s, pos + 1, 1)
				if (c == "u") {
					if (substr(s, pos + 2, 4) !~ /^[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]$/)
						return 0
					pos += 6
				} else if (c != "" && index("\"\\/bfnrt", c) > 0) {
					pos += 2
				} else {
					return 0
				}
				continue
			}
			if (index(ctl, c) > 0)
				return 0
			pos++
		}
		return 0
	}
	function j_num(   rest) {
		rest = substr(s, pos)
		if (!match(rest, /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?/))
			return 0
		pos += RLENGTH
		return 1
	}
	function j_obj(   id, c) {
		id = ++objects
		pos++
		j_ws()
		if (substr(s, pos, 1) == "}") {
			pos++
			return 1
		}
		while (1) {
			j_ws()
			if (!j_str())
				return 0
			if ((id, last) in names)
				return 0
			names[id, last] = 1
			j_ws()
			if (substr(s, pos, 1) != ":")
				return 0
			pos++
			if (!j_val())
				return 0
			j_ws()
			c = substr(s, pos, 1)
			pos++
			if (c == "}")
				return 1
			if (c != ",")
				return 0
		}
	}
	function j_arr(   c) {
		pos++
		j_ws()
		if (substr(s, pos, 1) == "]") {
			pos++
			return 1
		}
		while (1) {
			if (!j_val())
				return 0
			j_ws()
			c = substr(s, pos, 1)
			pos++
			if (c == "]")
				return 1
			if (c != ",")
				return 0
		}
	}
	function j_val(   c) {
		j_ws()
		c = substr(s, pos, 1)
		if (c == "{")
			return j_obj()
		if (c == "[")
			return j_arr()
		if (c == "\"")
			return j_str()
		if (substr(s, pos, 4) == "true") {
			pos += 4
			return 1
		}
		if (substr(s, pos, 5) == "false") {
			pos += 5
			return 1
		}
		if (substr(s, pos, 4) == "null") {
			pos += 4
			return 1
		}
		return j_num()
	}
	BEGIN {
		for (i = 1; i < 32; i++)
			ctl = ctl sprintf("%c", i)
	}
	{
		s = s (NR > 1 ? "\n" : "") $0
	}
	END {
		n = length(s)
		pos = 1
		if (!j_val())
			exit 1
		j_ws()
		if (pos <= n)
			exit 1
		exit 0
	}'
}

# json_seen <what the text is> <text> checks one document and keeps the answer
# as one line of the file that JSON_LOG names: the word "valid", or "INVALID"
# with what the text is and the text. A file and not a variable, because most
# documents of a suite are read inside a command substitution, and a variable
# set there is gone when the substitution ends. The suite sets JSON_LOG to a
# file that its own clean-up removes.
json_seen() {
	if json_valid "$2"; then
		echo valid >> "$JSON_LOG"
	else
		printf 'INVALID %s: %s' "$1" "$2" | tr '\n' ' ' >> "$JSON_LOG"
		echo >> "$JSON_LOG"
	fi
}

# json_checked <command> [<argument> ...] runs the command, prints what it
# printed and returns its status, and gives json_seen what it printed. A command
# that prints nothing printed no document, so there is nothing to check.
json_checked() {
	local out rc

	out=$("$@")
	rc=$?
	[ -z "$out" ] || json_seen "$*" "$out"
	printf '%s' "$out"
	return "$rc"
}

# json_report <label> ends a suite: one line for each document that was not
# valid, and two cases through the chk of the suite. The second case fails when
# no document reached the check, which is a suite that checks nothing.
json_report() {
	local seen=0 bad=0 line

	while IFS= read -r line; do
		seen=$((seen + 1))
		case "$line" in
		valid) ;;
		*)
			bad=$((bad + 1))
			echo "  FAIL $1: $line"
			;;
		esac
	done < "$JSON_LOG"
	chk "$1. each of the $seen documents that this suite read is valid JSON" "$bad" "0"
	chk "$1b. and the check saw documents" \
		"$([ "$seen" -gt 0 ] && echo yes || echo no)" "yes"
}

case "${0##*/}" in
json-valid.sh)
	fail=0

	chk() {
		if [ "$2" = "$3" ]; then
			echo "  ok   $1"
		else
			echo "  FAIL $1: got '$2' want '$3'"
			fail=1
		fi
	}

	verdict() {
		if json_valid "$1"; then
			echo valid
		else
			echo refused
		fi
	}

	TAB=$(printf '\t')
	NL='
'

	# --- 1. documents that are valid ------------------------------------------

	chk "1a. an empty object" "$(verdict '{}')" "valid"
	chk "1b. an empty array" "$(verdict '[]')" "valid"
	chk "1c. one member" "$(verdict '{"a":1}')" "valid"
	chk "1d. every type of value, nested" \
		"$(verdict '{"a":"x","b":[1,-2,3.5e+2,0,true,false,null],"c":{"d":[],"e":{}}}')" "valid"
	chk "1e. the escapes of a string" \
		"$(verdict '{"a":"q\"b\\s\/t\tn\nu\u00e9"}')" "valid"
	chk "1f. white space between the tokens" \
		"$(verdict " { \"a\" : 1 ,$NL \"b\" : [ 1 , 2 ] } ")" "valid"
	chk "1g. a string alone" "$(verdict '"x"')" "valid"
	chk "1h. a number alone" "$(verdict '0')" "valid"
	chk "1i. the same name in two objects of an array" \
		"$(verdict '[{"a":1},{"a":2}]')" "valid"
	chk "1j. the same name in an object and in the object inside it" \
		"$(verdict '{"a":{"a":1}}')" "valid"
	chk "1k. a document in the form of the collector" \
		"$(verdict '{"interface":"wan","up":true,"mtu":1384,"links":[{"slot":1,"state":"carrying","pin":{"dst":"203.0.113.7/32","dev":"eth0"}},{"slot":2,"state":"idle"}]}')" "valid"

	# --- 2. texts that are not a document -------------------------------------

	chk "2a. no text" "$(verdict '')" "refused"
	chk "2b. an object that is not closed" "$(verdict '{"a":1')" "refused"
	chk "2c. a comma with no member after it" "$(verdict '{"a":1,}')" "refused"
	chk "2d. two members with no comma" "$(verdict '{"a":1 "b":2}')" "refused"
	chk "2e. a name with no value" "$(verdict '{"a":}')" "refused"
	chk "2f. a name without quotes" "$(verdict '{a:1}')" "refused"
	chk "2g. a quote in a string that is not escaped" "$(verdict '{"a":"x"y"}')" "refused"
	chk "2h. an escape that JSON does not have" "$(verdict '{"a":"x\qy"}')" "refused"
	chk "2i. a tab character in a string" "$(verdict "{\"a\":\"x${TAB}y\"}")" "refused"
	chk "2j. a line break in a string" "$(verdict "{\"a\":\"x${NL}y\"}")" "refused"
	chk "2k. a number with a leading zero" "$(verdict '{"a":01}')" "refused"
	chk "2l. a sign with no digits" "$(verdict '{"a":-}')" "refused"
	chk "2m. a bare word where a value belongs" "$(verdict '{"a":up}')" "refused"
	chk "2n. a value with no name in an object" "$(verdict '{"a"}')" "refused"
	chk "2o. two documents" "$(verdict '{"a":1}{"b":2}')" "refused"
	chk "2p. text after the document" "$(verdict '{"a":1}x')" "refused"
	chk "2q. an array with a comma and no element" "$(verdict '[1,]')" "refused"
	chk "2r. an array that is not closed" "$(verdict '[1,2')" "refused"
	chk "2s. a Unicode escape with a character that is not hexadecimal" \
		"$(verdict '{"a":"\u12g4"}')" "refused"
	chk "2t. a string that is not closed" "$(verdict '{"a":"x}')" "refused"
	chk "2u. a name twice in one object" "$(verdict '{"a":1,"a":2}')" "refused"
	chk "2v. a word that starts as true and goes on" "$(verdict '{"a":truex}')" "refused"

	# --- 3. the record that a suite keeps --------------------------------------

	JSON_LOG=$(mktemp) || exit 1
	trap 'rm -f "$JSON_LOG"' EXIT

	json_seen first '{"a":1}'
	json_seen second '{"a":1,}'
	chk "3a. one line for each text, in order" "$(tr '\n' ';' < "$JSON_LOG")" \
		'valid;INVALID second: {"a":1,};'

	: > "$JSON_LOG"
	printer() { printf '%s' "$1"; return "$2"; }
	chk "3b. json_checked prints what the command printed" \
		"$(json_checked printer '{"b":2}' 0)" '{"b":2}'
	json_checked printer '{"b":2}' 3 > /dev/null
	chk "3c. and returns its status" "$?" "3"
	json_checked printer '' 0 > /dev/null
	chk "3d. a command that printed nothing gave no document to check" \
		"$(grep -c '' "$JSON_LOG")" "2"
	chk "3e. a text that is not valid goes to the record through it" \
		"$(json_checked printer '{"b":' 0 > /dev/null; grep -c '^INVALID ' "$JSON_LOG")" "1"

	exit $fail
	;;
esac
