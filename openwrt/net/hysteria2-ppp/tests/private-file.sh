#!/bin/sh
# Exercises hysteria_private_file in files/hysteria-ppp-common, and checks that
# each file of this package that holds a credential is made with it.
#
#   sh openwrt/net/hysteria2-ppp/tests/private-file.sh
#
# Runs anywhere with a POSIX shell, and like the other suites it is worth
# running under more than one:
#
#   for sh in dash bash busybox\ sh; do $sh tests/private-file.sh; done
#
# A file made with the shell's ordinary redirect has the mode the umask leaves,
# which for a root shell is usually 644, and a chmod after it comes too late for
# a reader that opened the file in between. So the file is made under a umask
# that gives it mode 600 from the start, and a file of that name that is already
# there is removed first.
#
#   Section 1  the mode, the caller's umask, and a file that is already there.
#   Section 2  a path that cannot be made.
#   Section 3  the four files that hold a credential use it.

SELF_DIR=$(dirname "$0")
FILES="$SELF_DIR/../files"

# shellcheck disable=SC1090,SC1091
. "$FILES/hysteria-ppp-common"

BASE=$(mktemp -d) || exit 1
trap 'chmod -R u+rwx "$BASE" 2>/dev/null; rm -rf "$BASE"' EXIT

fail=0

chk() {
	if [ "$2" = "$3" ]; then
		echo "  ok   $1"
	else
		echo "  FAIL $1: got '$2' want '$3'"
		fail=1
	fi
}

mode() { ls -l "$1" 2>/dev/null | cut -c1-10; }

# --- 1. the mode --------------------------------------------------------------

umask 022
F="$BASE/secret"
hysteria_private_file "$F"
chk "1a. it succeeds" "$?" "0"
chk "1b. under a wide umask the file has mode 600" "$(mode "$F")" "-rw-------"
chk "1c. the file is empty" "$(wc -c < "$F" | tr -d ' ')" "0"
chk "1d. the umask of the caller is as it was" "$(umask)" "0022"

umask 000
F="$BASE/secret-open"
hysteria_private_file "$F"
chk "1e. under no umask at all the file has mode 600" "$(mode "$F")" "-rw-------"
chk "1f. and that umask is as it was too" "$(umask)" "0000"

# A file that is already there, readable by everybody and with content.
umask 022
F="$BASE/wide"
echo "old content" > "$F"
chmod 644 "$F"
chk "1g. the file that is there is wide" "$(mode "$F")" "-rw-r--r--"
hysteria_private_file "$F"
chk "1h. after the call it has mode 600" "$(mode "$F")" "-rw-------"
chk "1i. and none of the old content" "$(cat "$F")" ""

# The same file again, as a second setup does.
echo "password" >> "$F"
hysteria_private_file "$F"
chk "1j. a second call leaves mode 600" "$(mode "$F")" "-rw-------"
chk "1k. and an empty file" "$(cat "$F")" ""

# A name that points somewhere else: the name is replaced, the target is not
# written to.
echo "elsewhere" > "$BASE/target"
ln -s "$BASE/target" "$BASE/link"
hysteria_private_file "$BASE/link"
chk "1l. a symbolic link of that name is replaced by a file" \
	"$(mode "$BASE/link")" "-rw-------"
chk "1m. and what it pointed at is not touched" "$(cat "$BASE/target")" "elsewhere"

# What the callers append afterwards keeps the mode.
F="$BASE/appended"
hysteria_private_file "$F"
echo "password hunter2" >> "$F"
chk "1n. content appended afterwards does not change the mode" \
	"$(mode "$F")" "-rw-------"

# --- 2. a path that cannot be made -------------------------------------------

if hysteria_private_file "$BASE/no-such-directory/secret" 2>/dev/null; then
	chk "2a. a path in a directory that does not exist fails" "succeeded" "failed"
else
	chk "2a. a path in a directory that does not exist fails" "failed" "failed"
fi
chk "2b. the umask is still the caller's" "$(umask)" "0022"

# --- 3. the four files ---------------------------------------------------------

chk "3a. the client configuration" \
	"$(sed -n '/^hysteria_write_config() {/,/^}/p' "$FILES/hysteria.sh" |
		grep -c -F 'hysteria_private_file "$file" || return 1')" "1"
chk "3b. the holder's pppd options" \
	"$(grep -c -F 'if ! hysteria_private_file "$holderopts"; then' "$FILES/hysteria.sh")" "1"
chk "3c. the environment of the supervisors" \
	"$(grep -c -F 'if ! hysteria_private_file "$lenv"; then' "$FILES/hysteria.sh")" "1"
chk "3d. a member's pppd options" \
	"$(sed -n '/^write_options() {/,/^}/p' "$FILES/hysteria-ppp-link" |
		grep -c -F 'hysteria_private_file "$OPTSFILE" || return 1')" "1"
chk "3e. none of the four is made with touch and a later chmod" \
	"$(cat "$FILES/hysteria.sh" "$FILES/hysteria-ppp-link" |
		grep -c -e 'touch "\$file"' -e 'touch "\$holderopts"' -e 'touch "\$lenv"' -e 'touch "\$OPTSFILE"')" "0"

exit $fail
