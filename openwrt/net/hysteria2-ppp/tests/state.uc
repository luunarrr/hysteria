#!/usr/bin/ucode -R
// Exercises the deterministic state engine, top-down sequential scheduler,
// DNS SD state-preserving merge, unified failure classifier, and Mythos 5.2
// holder redial fix in files/hysteria-state.uc.
//
//   ucode -R tests/state.uc

let dir = sourcepath(0, true);
if (!dir)
	dir = '.';

unshift(REQUIRE_SEARCH_PATH, dir + '/../files/*.uc');

let st = require('hysteria-state');

let fail = 0;

function chk(what, got, want) {
	if (got == want) {
		printf('  ok   %s\n', what);
	}
	else {
		printf('  FAIL %s: got %J want %J\n', what, got, want);
		fail++;
	}
}

// ---------------------------------------------------------------------------
// 1. Deterministic top-down sequential dialing + Mythos 5.2 pppd-first timeout

let servers = [
	{ server: '198.51.100.1:443', transport: 'udp',     origin: 'lac.example.net' },
	{ server: '198.51.100.1:443', transport: 'faketcp', origin: 'lac.example.net' },
	{ server: '198.51.100.2:443', transport: 'udp',     origin: 'lac.example.net' },
	{ server: '198.51.100.2:443', transport: 'faketcp', origin: 'lac.example.net' }
];

let iface = st.new_interface('vpn', {
	device: 'hy-vpn',
	multilink: true,
	max_links: 4,
	dns_discovery: true,
	route_pin: true,
	servers: servers
}, 100);

// Initial dial picks slot 1.
let d = st.next_dial_decision(iface);
chk('1a. first dial picks slot 1', d.action + ':' + d.slot.slot, 'dial:1');

let a1 = st.on_dial_start(iface, d.slot, 'holder', 1001, 100);
chk('1b. sequential guard blocks second dial while slot 1 is connecting',
	st.next_dial_decision(iface).action, 'wait_inflight');

// Slot 1 fails with client error -> failed, advances to slot 2.
st.on_client_event(iface, {
	slot_key: d.slot.key, attempt_id: a1, type: 'session_down',
	error: { layer: 'transport', code: 'DIAL_TIMEOUT', permanent: false }
}, 105);
let r1 = st.on_attempt_end(iface, d.slot, 16, false, 105);
chk('1c. slot 1 transitions directly to failed (no immediate retry)', r1.state, 'failed');
chk('1d. slot 1 error code is DIAL_TIMEOUT', d.slot.last_event.code, 'DIAL_TIMEOUT');
chk('1e. dial failure does not trigger DNS SD', r1.need_dns_sd, false);

// Slot 2 fails with client error.
d = st.next_dial_decision(iface);
chk('1f. next dial picks slot 2', d.slot.slot, 2);
let a2 = st.on_dial_start(iface, d.slot, 'holder', 1002, 106);
st.on_client_event(iface, {
	slot_key: d.slot.key, attempt_id: a2, type: 'session_down',
	error: { layer: 'transport', code: 'LINK_DOWN', permanent: false }
}, 111);
st.on_attempt_end(iface, d.slot, 16, false, 111);

// Slot 3: Mythos 5.2 case — pppd LCP timeout kills client mid-connect; client
// emits only 'signalled' (no session_down), pppd exits 16.
d = st.next_dial_decision(iface);
chk('1g. next dial picks slot 3', d.slot.slot, 3);
let a3 = st.on_dial_start(iface, d.slot, 'holder', 1003, 112);
st.on_client_event(iface, { slot_key: d.slot.key, attempt_id: a3, type: 'signalled' }, 142);
let r3 = st.on_attempt_end(iface, d.slot, 16, false, 142);
chk('1h. slot 3 pppd-first timeout marks slot 3 failed', r3.state, 'failed');
chk('1i. slot 3 classifies pppd exit 16 as HANGUP', d.slot.last_event.code, 'HANGUP');

// Next dial MUST pick slot 4 (never repeating slot 3).
d = st.next_dial_decision(iface);
chk('1j. after slot 3 pppd-first timeout, next dial picks slot 4', d.slot.slot, 4);

// ---------------------------------------------------------------------------
// 2. Carrying -> Failed preserves RX/TX & live For timer, triggers DNS SD

let a4 = st.on_dial_start(iface, d.slot, 'holder', 1004, 150);
st.on_client_event(iface, { slot_key: d.slot.key, attempt_id: a4, type: 'session_up', link_mru: 1390 }, 151);
st.on_bundle_up(iface, { device: 'hy-vpn', bundle: 'hysteria-vpn', device_mtu: 1384 }, 152);
st.on_client_event(iface, {
	slot_key: d.slot.key, attempt_id: a4, type: 'stats',
	rx_bytes: 500000, tx_bytes: 120000, rx_packets: 400, tx_packets: 100,
	for: 30, hist_step_ms: 1000, hist: '100:50'
}, 182);

let doc = st.render_interface(iface, 190, { up: true, mtu: 1384 }, null);
chk('2a. slot 4 is carrying', doc.links[3].state, 'carrying');
chk('2b. slot 4 For ticks cleanly', doc.links[3].for, 38);
chk('2c. slot 1 failed For ticks cleanly (never absent)', doc.links[0].for, 85);

// Slot 4 drops while carrying -> direct failed, RX/TX kept, For resets to 0 and ticks, DNS SD triggered!
st.on_client_event(iface, {
	slot_key: d.slot.key, attempt_id: a4, type: 'session_down',
	error: { layer: 'l2tp', code: 'LNS_DISCONNECTED', permanent: false, detail: 'peer reset' }
}, 200);
let r4 = st.on_attempt_end(iface, d.slot, 16, false, 200);
chk('2d. carrying link drop goes directly to failed', r4.state, 'failed');
chk('2e. carrying link drop triggers DNS SD', r4.need_dns_sd, true);

doc = st.render_interface(iface, 225, { up: false }, null);
chk('2f. failed slot preserves rx_bytes', doc.links[3].rx_bytes, 500000);
chk('2g. failed slot preserves tx_bytes', doc.links[3].tx_bytes, 120000);
chk('2h. failed slot For ticks (25s, never cleared)', doc.links[3].for, 25);
chk('2i. failed slot last_event carries structured reason', doc.links[3].last_event.code, 'LNS_DISCONNECTED');

// ---------------------------------------------------------------------------
// 3. DNS SD repopulation preserves existing entries and clears counters on new session

let m = st.merge_server_list(iface, [
	{ server: '198.51.100.3:443', transport: 'udp',     origin: 'lac.example.net' },
	{ server: '198.51.100.2:443', transport: 'faketcp', origin: 'lac.example.net' }
], 230);
chk('3a. merge adds 1 new server', length(m.added), 1);
chk('3b. merge removes 3 departed failed servers', length(m.removed), 3);
chk('3c. surviving slot keeps its rx_bytes after reorder', iface.slots[1].rx_bytes, 500000);
chk('3d. surviving slot keeps its failed state', iface.slots[1].state, 'failed');
chk('3e. new slot at index 1 starts idle', iface.slots[0].state, 'idle');

// Next pass keeps failed slot in failed state (never resets to idle) while
// preserving its For timer and rx_bytes until dialed again and session_up.
let failed_since = iface.slots[1].state_since;
st.begin_next_pass(iface, 240);
chk('3f. pass advance keeps failed slot in failed state (not idle)', iface.slots[1].state, 'failed');
chk('3f2. pass advance preserves failed slot state_since timer', iface.slots[1].state_since, failed_since);
chk('3g. pass advance keeps previous rx_bytes before new session_up', iface.slots[1].rx_bytes, 500000);
let dec_p2 = st.next_dial_decision(iface);
chk('3g2. next pass starts top-down at slot 1', dec_p2.action + ':' + (dec_p2.slot ? dec_p2.slot.slot : 0), 'dial:1');
let p2a1 = st.on_dial_start(iface, iface.slots[0], 'holder', 1009, 240);
st.on_attempt_end(iface, iface.slots[0], 16, false, 240);
let dec_p2_2 = st.next_dial_decision(iface);
chk('3g3. next pass retries failed slot 2 without resetting it to idle first', dec_p2_2.action + ':' + (dec_p2_2.slot ? dec_p2_2.slot.slot : 0), 'dial:2');

// New session_up on slot 2 clears RX/TX to 0 (clear-and-new).
let a5 = st.on_dial_start(iface, iface.slots[1], 'holder', 1005, 241);
chk('3h. dialing still keeps previous rx_bytes until session_up', iface.slots[1].rx_bytes, 500000);
st.on_client_event(iface, { slot_key: iface.slots[1].key, attempt_id: a5, type: 'session_up', link_mru: 1390 }, 242);
chk('3i. fresh session_up clears rx_bytes to 0', iface.slots[1].rx_bytes, 0);
chk('3j. fresh session_up clears tx_bytes to 0', iface.slots[1].tx_bytes, 0);

// ---------------------------------------------------------------------------
// 4. Unified classifier: refused never overwritten, permanent -> blocked, fail-open

let c_ref = st.classify_attempt_failure(null, 1, 'refused', null, 300);
chk('4a. bundle refusal classifies as refused (not retrying)', c_ref.state + ':' + c_ref.error.code, 'refused:MLPPP_JOIN_REFUSED');

let c_auth = st.classify_attempt_failure({ layer: 'hy_auth', code: 'AUTH_FAILED', permanent: true }, 16, null, null, 300);
chk('4b. AUTH_FAILED classifies as blocked', c_auth.state, 'blocked');

// Fail-open picks highest down=X/Y LINK_DEGRADED score once all slots fail.
let fo_if = st.new_interface('fo', {
	multilink: true, max_links: 2,
	servers: [
		{ server: '198.51.100.10:443', transport: 'udp' },
		{ server: '198.51.100.11:443', transport: 'udp' }
	]
}, 400);
for (let pair in [ [ 0, 'down=4/24' ], [ 1, 'down=14/24' ] ]) {
	let s = fo_if.slots[pair[0]];
	let aid = st.on_dial_start(fo_if, s, 'holder', 2000 + pair[0], 401);
	st.on_client_event(fo_if, {
		slot_key: s.key, attempt_id: aid, type: 'session_down',
		error: { layer: 'quality', code: 'LINK_DEGRADED', permanent: false, detail: pair[1] }
	}, 405);
	st.on_attempt_end(fo_if, s, 16, false, 405);
}
let fo_dec = st.next_dial_decision(fo_if);
chk('4c. all-degraded pass selects least-bad slot 2 for fail-open',
	fo_dec.action + ':' + (fo_dec.fail_open_slot ? fo_dec.fail_open_slot.slot : 0),
	'pass_exhausted:2');

// User stop does not mark slot failed.
let us_if = st.new_interface('us', {
	multilink: false, max_links: 1,
	servers: [ { server: '198.51.100.20:443', transport: 'udp' } ]
}, 500);
st.on_dial_start(us_if, us_if.slots[0], 'holder', 3001, 500);
let us_res = st.on_attempt_end(us_if, us_if.slots[0], null, true, 505);
chk('4d. user stop leaves slot idle (not failed)', us_if.slots[0].state, 'idle');
chk('4e. user stop flags user_stop=true', us_res.user_stop, true);

// Multilink member reaching connected (session_up) then refused by bundle join
// must NOT count as an established link drop (no spurious DNS SD trigger).
let mr_if = st.new_interface('mr', {
	multilink: true, max_links: 2, dns_discovery: true, bundle: 'hysteria-mr',
	servers: [
		{ server: '198.51.100.10:443', transport: 'udp' },
		{ server: '198.51.100.11:443', transport: 'udp' }
	]
}, 600);
let mr_h = st.on_dial_start(mr_if, mr_if.slots[0], 'holder', 4001, 600);
st.on_client_event(mr_if, { slot_key: mr_if.slots[0].key, attempt_id: mr_h, type: 'session_up' }, 601);
st.on_bundle_up(mr_if, { device: 'hy-mr', bundle: '""/local:59.59/hysteria-mr' }, 602);
chk('4f0. on_bundle_up preserves configured bundle name (does not overwrite with pppd TDB key)',
	mr_if.bundle, 'hysteria-mr');
let mr_m = st.on_dial_start(mr_if, mr_if.slots[1], 'member', 4002, 603);
st.on_client_event(mr_if, { slot_key: mr_if.slots[1].key, attempt_id: mr_m, type: 'session_up' }, 604);
st.on_member_pppd_line(mr_if, mr_if.slots[1], "Couldn't create ppp interface hy-mr: File exists", 605);
let mr_res = st.on_attempt_end(mr_if, mr_if.slots[1], 1, false, 605);
chk('4f. refused multilink member is not treated as established link drop',
	(mr_res.was_established ? '1' : '0') + ':' + (mr_res.need_dns_sd ? '1' : '0') + ':' + mr_res.state,
	'0:0:refused');

exit(fail);
