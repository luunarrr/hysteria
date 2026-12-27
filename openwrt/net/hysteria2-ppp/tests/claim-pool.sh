#!/bin/sh
# Exercises the slot claim pool in files/hysteria-ppp-common.
#
#   sh openwrt/net/hysteria2-ppp/tests/claim-pool.sh
#
# Runs anywhere with a POSIX shell -- the pool uses nothing but ln, readlink, rm,
# mkdir and kill -0, so it can be checked without a router. Worth running under
# more than one shell: the double-booking race this guards against was invisible
# under dash and reproduced immediately under bash, because the window it opens
# is only as wide as the scheduler makes it.
#
#   for sh in dash bash busybox\ sh; do $sh tests/claim-pool.sh; done
#
# Test 6 is the one that matters. An earlier version of the pool claimed a slot
# with mkdir and then wrote the owner's pid into a file inside it, leaving a
# window in which the claim existed with no owner recorded. A second claimant
# arriving in that window read no pid, concluded the slot was abandoned, and took
# it -- so twelve claimants over six slots issued seven, and two pppd would dial
# the same access concentrator. The fix was to make the claim a symlink whose
# target is the pid, so that creating it and recording its owner are one atomic
# step.

SELF_DIR=$(dirname "$0")
. "$SELF_DIR/../files/hysteria-ppp-common"

BASE=$(mktemp -d) || exit 1
trap 'rm -rf "$BASE"' EXIT

# The only thing overridden: the files live somewhere writable rather than in
# /var/run. Every function under test is the real one.
#
# The last two are here because releasing a slot also drops the state describing
# it, and a test suite that reaches into /var/run on the machine running it is
# one that behaves differently on a router than on a laptop.
hysteria_claims_dir()  { echo "$BASE/hysteria-$1.claims"; }
hysteria_rotor_file()  { echo "$BASE/hysteria-$1.rotor"; }
hysteria_slot_state()  { echo "$BASE/hysteria-$1-$2.state"; }
hysteria_slot_client() { echo "$BASE/hysteria-$1-$2.client"; }
# Redirected because hysteria_state_clear removes this too. Every path that
# function touches has to be pointed at the scratch directory or the suite issues
# rm -f against the host's real /var/run.
hysteria_slot_bytes()   { echo "$BASE/hysteria-$1-$2.bytes"; }
hysteria_slot_backoff() { echo "$BASE/hysteria-$1-$2.backoff"; }
hysteria_slot_yaml()    { echo "$BASE/hysteria-$1-$2.yaml"; }
hysteria_slot_lasterr() { echo "$BASE/hysteria-$1-$2.lasterr"; }
hysteria_meta_file()    { echo "$BASE/hysteria-$1.meta"; }
hysteria_floor_file()   { echo "$BASE/hysteria-$1.floor"; }
hysteria_gate_file()    { echo "$BASE/hysteria-$1.bundle"; }
NOW=1000
hysteria_uptime()       { echo "$NOW"; }

CFG=t
D=$(hysteria_claims_dir "$CFG")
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
	rm -rf "$D" "$BASE/hysteria-$CFG.rotor" "$BASE/hysteria-$CFG.floor" \
		"$BASE/hysteria-$CFG.meta" "$BASE"/hysteria-"$CFG"-*.backoff \
		"$BASE"/hysteria-"$CFG"-*.yaml "$BASE"/hysteria-"$CFG"-*.state \
		"$BASE"/hysteria-"$CFG"-*.client "$BASE"/hysteria-"$CFG"-*.bytes \
		"$BASE"/hysteria-"$CFG"-*.lasterr "$BASE/hysteria-$CFG.bundle"
	mkdir -p "$D"
}

# Twelve claimants over "count" slots, all started as close to simultaneously as
# the shell allows. seed_dead=1 pre-fills every slot with a dead owner, which is
# what forces the reap path.
contend() {
	local count="$1" seed_dead="$2" k=1
	reset
	if [ "$seed_dead" = 1 ]; then
		while [ "$k" -le "$count" ]; do ln -s 999991 "$D/$k"; k=$((k + 1)); done
	fi
	: > "$OUT"
	local i=0
	while [ "$i" -lt 12 ]; do
		( s=$(hysteria_claim_slot "$CFG" "$count") && echo "$s" >> "$OUT" ) &
		i=$((i + 1))
	done
	wait
}

reset
a=$(hysteria_claim_slot "$CFG" 3)
b=$(hysteria_claim_slot "$CFG" 3)
c=$(hysteria_claim_slot "$CFG" 3)
chk "1. claims are distinct and ascending" "$a$b$c" "123"

if d=$(hysteria_claim_slot "$CFG" 3); then
	chk "2. claiming past the count fails" "claimed $d" "refused"
else
	echo "  ok   2. claiming past the count fails"
fi

hysteria_release_slot "$CFG" 2
chk "3. a released slot is reusable" "$(hysteria_claim_slot "$CFG" 3)" "2"

# A claim whose owner is gone must be recoverable, or one SIGKILL costs a server
# for the lifetime of the interface.
reset; ln -s 999999 "$D/1"
chk "4. a claim with a dead owner is reaped" "$(hysteria_claim_slot "$CFG" 2)" "1"

# ...and one whose owner is alive must not be.
reset; ln -s $$ "$D/1"
chk "5. a claim with a live owner is left alone" "$(hysteria_claim_slot "$CFG" 2)" "2"

OUT=$BASE/out

# The race, on a pool that starts empty: only the creation path is exercised.
contend 6 0
chk "6. empty pool: no slot issued twice" "$(sort "$OUT" | tr -d '\n')" "$(sort -u "$OUT" | tr -d '\n')"
chk "7. empty pool: exactly as many winners as slots" "$(wc -l < "$OUT" | tr -d ' ')" "6"

# The race on the REAP path, which is the one that matters and the one the suite
# used to miss entirely. Every slot starts owned by a pid that no longer exists,
# which is the ordinary residue of a holder whose transport died -- so this is
# the hot path, not an edge case. An earlier version passed tests 6 and 7 while
# double-booking here in every single round.
#
# Repeated, because a race that reproduces "usually" is a race that a single
# green run says nothing about.
round=1
while [ "$round" -le 12 ]; do
	contend 6 1
	got=$(sort "$OUT" | tr -d '\n')
	uniq=$(sort -u "$OUT" | tr -d '\n')
	if [ "$got" != "$uniq" ]; then
		chk "8. reap path round $round: no slot issued twice" "$got" "$uniq"
		break
	fi
	if [ "$(wc -l < "$OUT" | tr -d ' ')" != "6" ]; then
		chk "8. reap path round $round: exactly as many winners as slots" \
			"$(wc -l < "$OUT" | tr -d ' ')" "6"
		break
	fi
	round=$((round + 1))
done
[ "$round" -gt 12 ] && echo "  ok   8. reap path: 12 rounds, no double-booking"

# A slot whose server is down must not pin every claimant to it. The rotor is
# what stops the dialer -- the only claimant that can run before a bundle exists
# -- from taking slot 1 on every single attempt and never reaching the others.
reset
first=$(hysteria_claim_slot "$CFG" 3); hysteria_release_slot "$CFG" "$first"
second=$(hysteria_claim_slot "$CFG" 3); hysteria_release_slot "$CFG" "$second"
third=$(hysteria_claim_slot "$CFG" 3); hysteria_release_slot "$CFG" "$third"
chk "9. successive claims rotate rather than repeat" "$first$second$third" "123"

# Retargeting hands a claim to the process that actually holds the server.
reset
sl=$(hysteria_claim_slot "$CFG" 2)
hysteria_claim_retarget "$CFG" "$sl" 424242
chk "10. retarget repoints the claim" "$(readlink "$D/$sl")" "424242"
HY_CLAIM_PID=""
hysteria_release_slot "$CFG" "$sl"
chk "11. release does not free a retargeted claim it no longer owns" \
	"$(readlink "$D/$sl")" "424242"

# Releasing someone else's claim must be a no-op, or a slow process cleaning up
# after being reaped would evict whoever took over from it.
reset; ln -s 999999 "$D/1"
hysteria_release_slot "$CFG" 1
chk "12. releasing a claim we do not hold does nothing" "$(readlink "$D/1")" "999999"

# Per-slot backoff & quarantine must stop the spare supervisor from immediately
# redialling a failed slot while another link or bundle gate is up.
reset
NOW=1000
hysteria_backoff_record "$CFG" 1 "LINK_DEGRADED"
chk "13a. first LINK_DEGRADED sets 60s quarantine" \
	"$(sed -n 's/^until=/u:/p;s/^step=/s:/p;s/^kind=/k:/p' "$(hysteria_slot_backoff "$CFG" 1)" | tr '\n' ',')" \
	"u:1060,s:60,k:quarantine,"
hysteria_backoff_record "$CFG" 1 "LINK_DEGRADED"
hysteria_backoff_record "$CFG" 1 "LINK_DEGRADED"
chk "13b. repeated LINK_DEGRADED escalates 60 -> 180 -> 600s" \
	"$(sed -n 's/^step=//p' "$(hysteria_slot_backoff "$CFG" 1)")" "600"

# Slot 1 is quarantined, Slot 2 is free: claimant skips Slot 1 and takes Slot 2.
picked=$(hysteria_claim_slot "$CFG" 2)
chk "14a. claim skips quarantined slot 1 and takes healthy slot 2" "$picked" "2"
# Now Slot 2 is held by a live process ($$): spare supervisor trying to claim a
# slot must NOT bypass Slot 1's quarantine!
if spare_pick=$(hysteria_claim_slot "$CFG" 2); then
	chk "14b. spare supervisor does not bypass active quarantine while sibling is up" "claimed $spare_pick" "refused"
else
	echo "  ok   14b. spare supervisor does not bypass active quarantine while sibling is up"
fi

# Bootstrap starvation guard: when NO slot is live and NO bundle gate exists,
# Pass 2 picks the earliest-expiring backed-off slot so ifup cannot deadlock.
reset
NOW=1000
hysteria_backoff_record "$CFG" 1 "LINK_DEGRADED" # until 1060
hysteria_backoff_record "$CFG" 2 "LINK_DOWN"     # until 1002
chk "15. bootstrap with zero live links picks earliest backoff slot" \
	"$(hysteria_claim_slot "$CFG" 2)" "2"

# Once uptime reaches until, the quarantined slot is eligible again.
hysteria_release_slot "$CFG" 2
: > "$(hysteria_gate_file "$CFG")"
NOW=1060
chk "16. expired quarantine becomes claimable again" \
	"$(hysteria_claim_slot "$CFG" 2)" "1"

# While a supervisor ($$) is still running post-exit diagnostics on a dead pppd
# (999992), no spare supervisor may reap the slot before release, and
# MLPPP_JOIN_REFUSED enters the quarantine ladder.
reset
sl=$(hysteria_claim_slot "$CFG" 1)
hysteria_claim_retarget "$CFG" "$sl" 999992
if stolen=$( ( hysteria_claim_slot "$CFG" 1 ) ); then
	chk "17a. spare supervisor cannot steal slot while supervisor post-mortem is live" "claimed $stolen" "refused"
else
	echo "  ok   17a. spare supervisor cannot steal slot while supervisor post-mortem is live"
fi
NOW=2000
hysteria_backoff_record "$CFG" "$sl" "MLPPP_JOIN_REFUSED"
hysteria_release_slot "$CFG" "$sl"
chk "17b. supervisor release frees both claim and .sup guard" \
	"$( [ -L "$D/$sl" ] || [ -L "$D/$sl.sup" ] && echo present || echo clean )" "clean"
chk "17c. MLPPP_JOIN_REFUSED enters 60s quarantine" \
	"$(sed -n 's/^until=/u:/p;s/^kind=/k:/p' "$(hysteria_slot_backoff "$CFG" "$sl")" | tr '\n' ',')" \
	"u:2060,k:quarantine,"

# If both pppd and supervisor were SIGKILLed outright, a new claimant reaps both.
reset
ln -s 999992 "$D/1"
ln -s 999993 "$D/1.sup"
chk "17d. dead pppd + dead supervisor are reaped cleanly" \
	"$(hysteria_claim_slot "$CFG" 1)|$( [ -L "$D/1.sup" ] && echo stale || echo clean )" "1|clean"

# AUTH_TOPEER_FAILED (e.g. RADIUS Simultaneous-Use refusal) enters the
# 60 -> 180 -> 600s quarantine ladder, and repeated transient failures cap
# backoff at 30s.
reset
NOW=3000
hysteria_backoff_record "$CFG" 1 "AUTH_TOPEER_FAILED"
hysteria_backoff_record "$CFG" 1 "AUTH_TOPEER_FAILED"
chk "18a. AUTH_TOPEER_FAILED escalates on quarantine ladder (60 -> 180s)" \
	"$(sed -n 's/^step=/s:/p;s/^kind=/k:/p' "$(hysteria_slot_backoff "$CFG" 1)" | tr '\n' ',')" \
	"s:180,k:quarantine,"

i=0
while [ "$i" -lt 9 ]; do
	hysteria_backoff_record "$CFG" 2 "LINK_DOWN"
	i=$((i + 1))
done
chk "18b. repeated transient failures cap backoff at 30s" \
	"$(sed -n 's/^step=/s:/p;s/^kind=/k:/p' "$(hysteria_slot_backoff "$CFG" 2)" | tr '\n' ',')" \
	"s:30,k:backoff,"

# Fail-open holder floor: prefer untried servers during a refusal cycle even
# when slot indices shuffle, and once every candidate in the cycle fails with at
# least one LINK_DEGRADED refusal, select the least-bad refused candidate.
reset
NOW=4000
printf "server: '198.51.100.1:443'\n" > "$(hysteria_slot_yaml "$CFG" 1)"
printf "server: '198.51.100.2:443'\n" > "$(hysteria_slot_yaml "$CFG" 2)"
printf "server: '198.51.100.3:443'\n" > "$(hysteria_slot_yaml "$CFG" 3)"
hysteria_floor_record "$CFG" "198.51.100.1:443" "LINK_DEGRADED" \
	"download path failed admission check (down=7/24 need=16 size=1213B ceiling=1213B elapsed=2s)"
chk "19a. incomplete cycle does not trigger fail-open" \
	"$(hysteria_floor_pick "$CFG" 3 "" && echo open || echo gated)" "gated"
echo 0 > "$(hysteria_rotor_file "$CFG")"
chk "19b. holder claim skips already-refused server even at rotor start" \
	"$(hysteria_claim_slot "$CFG" 3)" "2"
rm -f "$D/2"

# Simulate DNS probe reordering servers across slots while 1 and 2 were already
# refused and 3 failed QUIC dial: all 3 candidates tried -> least-bad (down=14)
# wins regardless of its new slot index.
printf "server: '198.51.100.3:443'\n" > "$(hysteria_slot_yaml "$CFG" 1)"
printf "server: '198.51.100.1:443'\n" > "$(hysteria_slot_yaml "$CFG" 2)"
printf "server: '198.51.100.2:443'\n" > "$(hysteria_slot_yaml "$CFG" 3)"
hysteria_floor_record "$CFG" "198.51.100.2:443" "LINK_DEGRADED" \
	"download path failed admission check (down=14/24 need=16 size=1213B ceiling=1213B elapsed=2s)"
hysteria_floor_record "$CFG" "198.51.100.3:443" "LINK_DOWN" ""
HY_FLOOR_SLOT="" HY_FLOOR_SERVER="" HY_FLOOR_REASON="" HY_FLOOR_DETAIL=""
hysteria_floor_pick "$CFG" 3 ""
chk "19c. completed cycle picks least-bad LINK_DEGRADED candidate at its current slot" \
	"$HY_FLOOR_SLOT|$HY_FLOOR_SERVER|$HY_FLOOR_REASON" "3|198.51.100.2:443|LINK_DEGRADED"
chk "19d. floor file is consumed so the next cycle starts clean" \
	"$( [ -e "$(hysteria_floor_file "$CFG")" ] && echo kept || echo consumed )" "consumed"

# All-LINK_DOWN cycle (no admission refusal) clears the cycle without failing open.
reset
NOW=5000
printf "server: '198.51.100.1:443'\n" > "$(hysteria_slot_yaml "$CFG" 1)"
printf "server: '198.51.100.2:443'\n" > "$(hysteria_slot_yaml "$CFG" 2)"
hysteria_floor_record "$CFG" "198.51.100.1:443" "LINK_DOWN" ""
hysteria_floor_record "$CFG" "198.51.100.2:443" "LINK_DOWN" ""
chk "19e. pure LINK_DOWN cycle does not fail open" \
	"$(hysteria_floor_pick "$CFG" 2 "" && echo open || echo gated)" "gated"

# Capped concurrency (max_active < count): enforces concurrent limit while
# rotating across ALL slots in the pool (even after bundle gate is open).
reset
: > "$(hysteria_gate_file "$CFG")"
c1=$(hysteria_claim_slot "$CFG" 5 2)
c2=$(hysteria_claim_slot "$CFG" 5 2)
if c3=$(hysteria_claim_slot "$CFG" 5 2); then
	chk "20a. max_active=2 caps live claims over 5-slot pool" "claimed $c3" "refused"
else
	chk "20a. max_active=2 claims first two slots and refuses 3rd" "$c1$c2" "12"
fi

# Releasing one slot rotates to slots 3 -> 4 -> 5 -> 1 -> 2 across all 5 LACs
# even with the bundle gate open.
hysteria_release_slot "$CFG" "$c2"
c3=$(hysteria_claim_slot "$CFG" 5 2)
hysteria_release_slot "$CFG" "$c1"
c4=$(hysteria_claim_slot "$CFG" 5 2)
hysteria_release_slot "$CFG" "$c3"
c5=$(hysteria_claim_slot "$CFG" 5 2)
hysteria_release_slot "$CFG" "$c4"
c6=$(hysteria_claim_slot "$CFG" 5 2)
hysteria_release_slot "$CFG" "$c5"
c7=$(hysteria_claim_slot "$CFG" 5 2)
chk "20b. capped pool rotates across all 5 LACs with gate open" "$c3$c4$c5$c6$c7" "34512"

# Concurrent contention under max_active < count: 12 simultaneous claimants
# over 6 slots with max_active=2 must produce at most 2 distinct winners.
reset
: > "$OUT"
i=0
while [ "$i" -lt 12 ]; do
	( s=$(hysteria_claim_slot "$CFG" 6 2) && echo "$s" >> "$OUT" ) &
	i=$((i + 1))
done
wait
chk "20c. capped contention: no slot issued twice" \
	"$(sort "$OUT" | tr -d '\n')" "$(sort -u "$OUT" | tr -d '\n')"
chk "20d. capped contention: at most max_active=2 winners" \
	"$(wc -l < "$OUT" | tr -d ' ')" "2"

exit $fail
