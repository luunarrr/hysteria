// Pure deterministic state machine, slot scheduler, DNS SD list merger,
// and unified error classifier for hysteria-mgr.
//
// Zero filesystem or process side effects so every transition can be exercised
// offline in unit tests.

const SCHEMA = 2;
const MAX_LINKS = 16;
const MP_OVERHEAD = 6;
const IPV6_MIN_MTU = 1280;

const PASS_COOLDOWN_DOWN_SEC = 5;
const PASS_COOLDOWN_DEGRADED_SEC = 10;

// Valid per-slot states.
const ST_IDLE       = 'idle';
const ST_CONNECTING = 'connecting';
const ST_CONNECTED  = 'connected';
const ST_CARRYING   = 'carrying';
const ST_RETRYING   = 'retrying';
const ST_FAILED     = 'failed';
const ST_REFUSED    = 'refused';
const ST_BLOCKED    = 'blocked';

// Maps standard pppd numeric exit codes (pppd(8)) to structured errors.
const PPPD_EXIT_MAP = {
	'2':  { layer: 'config',   code: 'OPTION_ERROR',       permanent: true  },
	'3':  { layer: 'config',   code: 'NOT_ROOT',           permanent: true  },
	'4':  { layer: 'config',   code: 'NO_KERNEL_SUPPORT',  permanent: true  },
	'5':  { layer: 'ppp',      code: 'USER_REQUEST',       permanent: false },
	'6':  { layer: 'ppp',      code: 'LOCK_FAILED',        permanent: false },
	'7':  { layer: 'ppp',      code: 'OPEN_FAILED',        permanent: false },
	'8':  { layer: 'ppp',      code: 'CONNECT_FAILED',     permanent: false },
	'9':  { layer: 'config',   code: 'PTYCMD_FAILED',      permanent: false },
	'10': { layer: 'ppp',      code: 'NEGOTIATION_FAILED', permanent: false },
	'11': { layer: 'ppp_auth', code: 'PEER_AUTH_FAILED',   permanent: false },
	'12': { layer: 'ppp',      code: 'IDLE_TIMEOUT',       permanent: false },
	'13': { layer: 'ppp',      code: 'CONNECT_TIME',       permanent: false },
	'14': { layer: 'ppp',      code: 'CALLBACK',           permanent: false },
	'15': { layer: 'ppp',      code: 'PEER_DEAD',          permanent: false },
	'16': { layer: 'ppp',      code: 'HANGUP',             permanent: false },
	'17': { layer: 'ppp',      code: 'LOOPBACK',           permanent: false },
	'18': { layer: 'ppp',      code: 'INIT_FAILED',        permanent: false },
	'19': { layer: 'ppp_auth', code: 'AUTH_TOPEER_FAILED', permanent: false },
	'20': { layer: 'ppp',      code: 'TRAFFIC_LIMIT',      permanent: false },
	'21': { layer: 'ppp_auth', code: 'CNID_AUTH_FAILED',   permanent: false }
};

function slot_key(transport, server) {
	let s = (server == null) ? '' : '' + server;
	let t = (transport == null) ? '' : '' + transport;
	return t != '' ? (t + ':' + s) : s;
}

function pppd_exit_error(code, at) {
	if (code == null || code <= 0)
		return null;
	let k = '' + int(code);
	let m = PPPD_EXIT_MAP[k];
	if (m) {
		return {
			layer: m.layer,
			code: m.code,
			permanent: m.permanent,
			detail: '',
			at: at
		};
	}
	return {
		layer: 'ppp',
		code: 'LINK_DOWN',
		permanent: false,
		detail: sprintf('pppd exited %d', int(code)),
		at: at
	};
}

function parse_floor_score(detail) {
	if (type(detail) != 'string')
		return 0;
	let m = match(detail, /down=([0-9]+)\/[0-9]+/);
	return m ? int(m[1], 10) : 0;
}

// Unified failure classifier: combines Go client structured error, pppd bundle
// join verdict, pppd auth refusal line, and pppd exit status in deterministic
// priority order.
//
// Returns { state: 'blocked'|'refused'|'failed', error: { layer, code, permanent, detail, at } }.
function classify_attempt_failure(client_err, pppd_exit, pppd_join, pppd_auth_detail, now) {
	// 1. Permanent Hysteria auth/route errors win above all.
	if (client_err && (client_err.code == 'AUTH_FAILED' || client_err.code == 'NO_ROUTE' || client_err.permanent)) {
		return {
			state: ST_BLOCKED,
			error: {
				layer: client_err.layer || 'hy_auth',
				code: client_err.code || 'AUTH_FAILED',
				permanent: true,
				detail: client_err.detail || '',
				at: now
			}
		};
	}

	// 2. Explicit MLPPP bundle join refusal from pppd.
	if (pppd_join == 'refused') {
		return {
			state: ST_REFUSED,
			error: {
				layer: 'bundle',
				code: 'MLPPP_JOIN_REFUSED',
				permanent: false,
				detail: 'pppd authenticated and was then refused by the bundle',
				at: now
			}
		};
	}

	// 3. Explicit PPP CHAP/PAP/EAP refusal from pppd log.
	if (type(pppd_auth_detail) == 'string' && pppd_auth_detail != '') {
		return {
			state: ST_FAILED,
			error: {
				layer: 'ppp_auth',
				code: 'AUTH_TOPEER_FAILED',
				permanent: false,
				detail: pppd_auth_detail,
				at: now
			}
		};
	}

	// 4. Structured non-permanent client error (quality, l2tp, transport).
	if (client_err && type(client_err.code) == 'string' && client_err.code != '') {
		return {
			state: ST_FAILED,
			error: {
				layer: client_err.layer || 'transport',
				code: client_err.code,
				permanent: false,
				detail: client_err.detail || '',
				at: now
			}
		};
	}

	// 5. pppd exit status (covers Mythos 5.2: pppd hit LCP timeout before client).
	let pe = pppd_exit_error(pppd_exit, now);
	if (pe) {
		return {
			state: pe.permanent ? ST_BLOCKED : ST_FAILED,
			error: pe
		};
	}

	// 6. Fallback when neither client nor pppd provided a specific code.
	return {
		state: ST_FAILED,
		error: {
			layer: 'transport',
			code: 'LINK_DOWN',
			permanent: false,
			detail: '',
			at: now
		}
	};
}

function make_slot(index, entry, now) {
	let tr = entry.transport || '';
	let srv = entry.server || '';
	return {
		slot: index,
		key: slot_key(tr, srv),
		server: srv,
		origin: entry.origin || '',
		transport: tr,
		yaml: entry.yaml || '',
		role: null,
		state: ST_IDLE,
		state_since: now,
		attempted_pass: 0,
		attempt_id: 0,
		pid: null,
		client_pid: null,
		joined: null,
		joined_by: null,
		rx_bytes: null,
		tx_bytes: null,
		rx_packets: null,
		tx_packets: null,
		counted_for: null,
		hist_step_ms: null,
		hist: null,
		link_mru: null,
		path_mru: null,
		pin: null,
		last_event: null,
		// Per-attempt transient diagnostics (cleared on each dial start).
		client_err: null,
		client_signalled: false,
		pppd_join: null,
		pppd_auth: null,
		draining: false,
		// Runtime handle metadata (used by daemon, ignored by pure state).
		proc: null,
		pppdlog: null,
		optsfile: null,
		join_timer: null
	};
}

function new_interface(name, cfg, now) {
	let slots_cfg = (type(cfg.servers) == 'array') ? cfg.servers : [];
	let multilink = cfg.multilink ? true : false;
	let max_links = int(cfg.max_links || 0);
	if (max_links < 1)
		max_links = length(slots_cfg) > 0 ? length(slots_cfg) : 1;
	if (!multilink)
		max_links = 1;
	if (max_links > MAX_LINKS)
		max_links = MAX_LINKS;

	let iface = {
		interface: name,
		device: cfg.device || '',
		multilink: multilink,
		max_links: max_links,
		servers_ignored: int(cfg.servers_ignored || 0),
		bundle: cfg.bundle || '',
		endpoint: cfg.endpoint || '',
		mtu: cfg.mtu != null ? int(cfg.mtu) : null,
		link_mru: cfg.link_mru != null ? int(cfg.link_mru) : null,
		mtu_configured: cfg.mtu_configured != null ? int(cfg.mtu_configured) : null,
		mtu_slot: cfg.mtu_slot != null ? int(cfg.mtu_slot) : null,
		mtu_server: cfg.mtu_server || '',
		device_mtu: null,
		mtu_pending: null,
		ipv6: cfg.ipv6 || null,
		ipv6_cause: cfg.ipv6_cause || null,
		ipv6_need: cfg.ipv6_need != null ? int(cfg.ipv6_need) : null,
		route_pin: cfg.route_pin != null ? (cfg.route_pin ? true : false) : null,
		dns_discovery: cfg.dns_discovery ? true : false,
		config_digest: cfg.config_digest || '',
		bundle_formed: false,
		device_up: false,
		next_attempt_id: 1,
		pass_number: 1,
		pass_cooldown_until: 0,
		dns_inflight: false,
		dns_pending: false,
		fail_open_key: null,
		fail_open_reason: null,
		fail_open_detail: null,
		last_error: null,
		slots: []
	};

	for (let i = 0; i < length(slots_cfg) && i < MAX_LINKS; i++)
		push(iface.slots, make_slot(i + 1, slots_cfg[i], now));

	return iface;
}

function find_slot_by_key(iface, key) {
	if (!iface || !key)
		return null;
	for (let s in iface.slots) {
		if (s.key == key)
			return s;
	}
	return null;
}

function find_slot_by_index(iface, idx) {
	if (!iface || idx == null)
		return null;
	for (let s in iface.slots) {
		if (s.slot == idx)
			return s;
	}
	return null;
}

function find_holder_slot(iface) {
	if (!iface)
		return null;
	for (let s in iface.slots) {
		if (s.role == 'holder' && (s.state == ST_CONNECTING || s.state == ST_CONNECTED || s.state == ST_CARRYING))
			return s;
	}
	return null;
}

function active_limit(iface) {
	let n = length(iface.slots);
	if (n < 1)
		return 0;
	if (!iface.multilink)
		return 1;
	return iface.max_links < n ? iface.max_links : n;
}

function count_established(iface) {
	let c = 0;
	for (let s in iface.slots) {
		if (s.state == ST_CARRYING || s.state == ST_CONNECTED)
			c++;
	}
	return c;
}

function count_carrying(iface) {
	let c = 0;
	for (let s in iface.slots) {
		if (s.state == ST_CARRYING)
			c++;
	}
	return c;
}

function has_dial_in_flight(iface) {
	for (let s in iface.slots) {
		if (s.state == ST_CONNECTING)
			return true;
		// In multilink, a member that reached connected (session_up) is still
		// settling its bundle join verdict before we start the next sequential dial.
		if (iface.multilink && s.state == ST_CONNECTED)
			return true;
	}
	return false;
}

// Reconciles a new ordered server list (from DNS SD or config reload) into
// iface.slots while preserving state, timers, RX/TX, and live processes for
// every server entry that remains in the list.
//
// Returns { removed: [slot...], added: [slot...], draining: [slot...] }.
function merge_server_list(iface, new_entries, now) {
	let by_key = {};
	for (let s in iface.slots)
		by_key[s.key] = s;

	let next_slots = [];
	let seen = {};
	let added = [];

	for (let i = 0; i < length(new_entries) && length(next_slots) < MAX_LINKS; i++) {
		let ent = new_entries[i];
		if (!ent || !ent.server)
			continue;
		let k = slot_key(ent.transport, ent.server);
		if (seen[k])
			continue;
		seen[k] = true;

		let existing = by_key[k];
		if (existing) {
			existing.slot = length(next_slots) + 1;
			existing.server = ent.server;
			if (ent.origin != null)
				existing.origin = ent.origin;
			if (ent.transport != null)
				existing.transport = ent.transport;
			if (ent.yaml != null && ent.yaml != '')
				existing.yaml = ent.yaml;
			existing.draining = false;
			push(next_slots, existing);
		}
		else {
			let fresh = make_slot(length(next_slots) + 1, ent, now);
			push(next_slots, fresh);
			push(added, fresh);
		}
	}

	let removed = [];
	let draining = [];
	for (let s in iface.slots) {
		if (seen[s.key])
			continue;
		if (s.state == ST_CARRYING || s.state == ST_CONNECTED || s.state == ST_CONNECTING) {
			// Keep live link while replacement connects so traffic never blackholes;
			// once removed link drops or replacement joins, daemon tears it down.
			s.draining = true;
			s.slot = length(next_slots) + 1;
			push(next_slots, s);
			push(draining, s);
		}
		else {
			push(removed, s);
		}
	}

	iface.slots = next_slots;
	return { removed: removed, added: added, draining: draining };
}

// Checks whether every non-draining slot has failed in the current pass and
// selects the least-bad LINK_DEGRADED candidate for fail-open when zero links
// are established.
function pick_fail_open_slot(iface) {
	if (count_established(iface) > 0)
		return null;

	let best = null;
	let best_score = -1;
	let has_degraded = false;

	let cur_pass = iface.pass_number || 1;
	for (let s in iface.slots) {
		if (s.draining)
			continue;
		if (s.state == ST_CONNECTING || s.state == ST_CONNECTED || s.state == ST_CARRYING)
			return null;
		if (s.state != ST_BLOCKED && (s.attempted_pass || 0) < cur_pass)
			return null;
		if (s.last_event && s.last_event.code == 'LINK_DEGRADED') {
			has_degraded = true;
			let sc = parse_floor_score(s.last_event.detail);
			if (sc > best_score) {
				best_score = sc;
				best = s;
			}
		}
	}

	return has_degraded ? best : null;
}

// Strict top-down sequential selector.
//
// Returns:
//   { action: 'dial', slot: <slot>, fail_open: bool }
//   { action: 'wait_inflight' }
//   { action: 'satisfied' }
//   { action: 'pass_exhausted', fail_open_slot: <slot|null> }
function next_dial_decision(iface) {
	let target = active_limit(iface);
	if (target < 1)
		return { action: 'satisfied' };

	// Count non-draining established links toward capacity.
	let healthy = 0;
	for (let s in iface.slots) {
		if (!s.draining && (s.state == ST_CARRYING || s.state == ST_CONNECTED))
			healthy++;
	}
	if (healthy >= target)
		return { action: 'satisfied' };

	// Strict sequential pacing: at most one dial in flight at a time.
	if (has_dial_in_flight(iface))
		return { action: 'wait_inflight' };

	// Fail-open slot selected from a completed degraded-admission pass takes priority.
	if (iface.fail_open_key) {
		let fo = find_slot_by_key(iface, iface.fail_open_key);
		if (fo && !fo.draining && fo.state != ST_BLOCKED)
			return { action: 'dial', slot: fo, fail_open: true };
		iface.fail_open_key = null;
	}

	// Deterministic top-down scan: slot 1 -> slot N, pick first eligible slot
	// not yet attempted in the current pass. Slots retain their Failed/Refused
	// state and timer until their turn comes up in the new pass.
	let cur_pass = iface.pass_number || 1;
	for (let s in iface.slots) {
		if (s.draining)
			continue;
		if (s.state == ST_CARRYING || s.state == ST_CONNECTED || s.state == ST_CONNECTING || s.state == ST_BLOCKED)
			continue;
		if ((s.attempted_pass || 0) < cur_pass)
			return { action: 'dial', slot: s, fail_open: false };
	}

	return {
		action: 'pass_exhausted',
		fail_open_slot: pick_fail_open_slot(iface)
	};
}

// Starts a new pass after all slots in the previous pass were attempted.
// Does NOT reset Failed/Refused slots back to Idle — each slot keeps its
// previous state, For timer, RX/TX, and last_event until it is dialed again.
function begin_next_pass(iface, now) {
	iface.pass_number = (iface.pass_number || 1) + 1;
	iface.pass_cooldown_until = 0;

	let eligible = 0;
	for (let s in iface.slots) {
		if (s.draining)
			continue;
		if (s.state == ST_IDLE || s.state == ST_FAILED || s.state == ST_REFUSED)
			eligible++;
	}
	return eligible;
}

// Records the start of a dial attempt on a slot.
// Does NOT clear previous rx_bytes/tx_bytes yet — those clear only when the
// new session actually comes up (clear-and-new on session_up).
function on_dial_start(iface, slot, role, pid, now) {
	let attempt_id = iface.next_attempt_id++;
	slot.role = role;
	slot.attempt_id = attempt_id;
	slot.attempted_pass = iface.pass_number || 1;
	slot.pid = pid;
	slot.client_pid = null;
	slot.joined = null;
	slot.joined_by = null;
	slot.client_err = null;
	slot.client_signalled = false;
	slot.pppd_join = null;
	slot.pppd_auth = null;
	slot.pin = null;
	slot.state = ST_CONNECTING;
	slot.state_since = now;

	if (iface.fail_open_key == slot.key)
		iface.fail_open_key = null;

	return attempt_id;
}

// Applies one structured event datagram from hysteria2-ppp client.
function on_client_event(iface, ev, now) {
	if (!iface || type(ev) != 'object')
		return { matched: false };

	let slot = find_slot_by_key(iface, ev.slot_key);
	if (!slot)
		return { matched: false };

	// Ignore stale events from previous attempts.
	if (ev.attempt_id != null && ev.attempt_id > 0 && slot.attempt_id > 0 && ev.attempt_id != slot.attempt_id)
		return { matched: false, stale: true };

	let etype = ev.type;
	if (etype == 'dialing') {
		if (ev.pid > 0)
			slot.client_pid = ev.pid;
		return { matched: true };
	}

	if (etype == 'route_pin') {
		if (type(ev.pin) == 'object' && ev.pin.dst && ev.pin.dev) {
			slot.pin = {
				dst: '' + ev.pin.dst,
				via: ev.pin.via ? ('' + ev.pin.via) : '',
				dev: '' + ev.pin.dev
			};
		}
		return { matched: true };
	}

	if (etype == 'route_unpin') {
		slot.pin = null;
		return { matched: true };
	}

	if (etype == 'session_up') {
		// Clear-and-new counters on fresh session establishment.
		slot.rx_bytes = 0;
		slot.tx_bytes = 0;
		slot.rx_packets = 0;
		slot.tx_packets = 0;
		slot.counted_for = 0;
		slot.hist_step_ms = null;
		slot.hist = null;
		slot.last_event = null;
		slot.link_mru = (ev.link_mru > 0) ? int(ev.link_mru) : null;
		slot.path_mru = (ev.path_mru > 0 && slot.link_mru != null && ev.path_mru < slot.link_mru)
			? int(ev.path_mru) : null;

		if (iface.multilink) {
			if (slot.joined === true || (slot.role == 'holder' && iface.bundle_formed)) {
				slot.joined = true;
				if (!slot.joined_by)
					slot.joined_by = (slot.role == 'holder') ? 'bundle-created' : 'link-attached';
				if (slot.state != ST_CARRYING) {
					slot.state = ST_CARRYING;
					slot.state_since = now;
				}
			}
			else if (slot.state != ST_CONNECTED) {
				slot.state = ST_CONNECTED;
				slot.state_since = now;
			}
		}
		else {
			if (slot.state != ST_CONNECTED) {
				slot.state = ST_CONNECTED;
				slot.state_since = now;
			}
		}

		// A session came up: clear any interface-level last_error / fail-open state.
		iface.last_error = null;
		iface.fail_open_key = null;
		return { matched: true, session_up: true };
	}

	if (etype == 'stats') {
		if (ev.rx_bytes != null)
			slot.rx_bytes = int(ev.rx_bytes);
		if (ev.tx_bytes != null)
			slot.tx_bytes = int(ev.tx_bytes);
		if (ev.rx_packets != null)
			slot.rx_packets = int(ev.rx_packets);
		if (ev.tx_packets != null)
			slot.tx_packets = int(ev.tx_packets);
		if (ev.for != null)
			slot.counted_for = int(ev.for);
		if (ev.hist_step_ms > 0 && type(ev.hist) == 'string' && ev.hist != '') {
			slot.hist_step_ms = int(ev.hist_step_ms);
			slot.hist = ev.hist;
		}
		return { matched: true };
	}

	if (etype == 'session_down') {
		if (type(ev.error) == 'object')
			slot.client_err = ev.error;
		return { matched: true };
	}

	if (etype == 'signalled') {
		slot.client_signalled = true;
		return { matched: true };
	}

	return { matched: false };
}

// Processes a line from a member pppd's logfile to settle bundle join or PPP auth.
function on_member_pppd_line(iface, slot, line, now) {
	if (!slot || type(line) != 'string' || line == '')
		return { changed: false };

	if (slot.joined === null && index(line, 'Link attached to') >= 0) {
		slot.joined = true;
		slot.joined_by = 'link-attached';
		slot.pppd_join = 'attached';
		slot.last_event = null;
		if (slot.state != ST_CARRYING) {
			slot.state = ST_CARRYING;
			slot.state_since = now;
		}
		return { changed: true, joined: true };
	}

	if (slot.joined === null && index(line, "Couldn't create ppp interface") >= 0) {
		slot.joined = false;
		slot.pppd_join = 'refused';
		return { changed: true, refused: true };
	}

	if (!slot.pppd_auth && match(line, /(CHAP|PAP|EAP) authentication failed/)) {
		slot.pppd_auth = trim(line);
		return { changed: true, auth_failed: true };
	}

	return { changed: false };
}

// Called when hysteria-ppp-up reports that the holder created the bundle (or
// came up as a single link).
function on_bundle_up(iface, info, now) {
	iface.device_up = true;
	if (info.device)
		iface.device = info.device;
	if (info.device_mtu > 0)
		iface.device_mtu = int(info.device_mtu);

	let has_bundle = (type(info.bundle) == 'string' && info.bundle != '');
	if (iface.multilink && has_bundle) {
		iface.bundle_formed = true;
		// Keep iface.bundle as the configured pppd bundle option name (e.g.
		// "hysteria-hyena"): pppd's $BUNDLENAME is its internal TDB key
		// ('""/local:.../hysteria-hyena'), which would break member bundle joins
		// if passed back into member pppd's "bundle" option.
	}
	else if (!iface.multilink) {
		iface.bundle_formed = false;
	}
	else {
		// Peer refused MRRU: single-link degraded bundle.
		iface.bundle_formed = false;
	}

	iface.last_error = null;
	iface.fail_open_key = null;

	let holder = find_holder_slot(iface);
	if (holder) {
		if (iface.multilink && iface.bundle_formed) {
			holder.joined = true;
			holder.joined_by = 'bundle-created';
			if (holder.state != ST_CARRYING) {
				holder.state = ST_CARRYING;
				holder.state_since = now;
			}
			holder.last_event = null;
		}
		else if (holder.state == ST_CONNECTING) {
			holder.state = ST_CONNECTED;
			holder.state_since = now;
			holder.last_event = null;
		}
	}

	return { bundle_formed: iface.bundle_formed };
}

function on_bundle_down(iface, now) {
	iface.bundle_formed = false;
	iface.device_up = false;
	iface.device_mtu = null;
}

// Called when a holder or member attempt terminates.
//
// Per user policy:
//   - Direct transition to failed/refused/blocked (no immediate retry on same slot).
//   - Preserve rx_bytes, tx_bytes, role, and tick state_since = now (For never '-').
//   - If an established link dropped (carrying/connected), request DNS SD repopulation.
//   - If user_stop is true (user ifdown), do NOT mark failed.
function on_attempt_end(iface, slot, pppd_exit, user_stop, now) {
	if (!slot)
		return { was_established: false, need_dns_sd: false, permanent: false };

	let was_established = (slot.state == ST_CARRYING) ||
		(slot.state == ST_CONNECTED && (!iface.multilink || (slot.role == 'holder' && iface.device_up && !iface.bundle_formed)));

	slot.pid = null;
	slot.client_pid = null;
	slot.pin = null;

	// If slot was draining (already dropped from DNS SD list), remove it cleanly.
	if (slot.draining) {
		let remaining = [];
		for (let s in iface.slots) {
			if (s !== slot) {
				s.slot = length(remaining) + 1;
				push(remaining, s);
			}
		}
		iface.slots = remaining;
		return { was_established: was_established, need_dns_sd: false, permanent: false, drained: true };
	}

	if (user_stop || pppd_exit == 5) {
		slot.state = ST_IDLE;
		slot.state_since = now;
		slot.attempted_pass = 0;
		return { was_established: was_established, need_dns_sd: false, permanent: false, user_stop: true };
	}

	let res = classify_attempt_failure(slot.client_err, pppd_exit, slot.pppd_join, slot.pppd_auth, now);
	slot.state = res.state;
	slot.state_since = now;
	slot.last_event = res.error;

	if (!iface.device_up)
		iface.last_error = res.error;

	return {
		was_established: was_established,
		need_dns_sd: (iface.dns_discovery && was_established),
		permanent: res.error.permanent,
		state: res.state,
		error: res.error
	};
}

// Computes the interface-level bundle_state and state strings.
function compute_bundle_state(iface, device_up) {
	if (!iface.multilink)
		return 'off';
	if (!device_up)
		return 'down';
	if (iface.bundle_formed)
		return 'formed';
	return 'refused';
}

// Produces the schema 2 JSON document for one interface.
function render_interface(iface, now, dev_stats, gate_info) {
	let dev_up = (dev_stats && dev_stats.up != null) ? (dev_stats.up ? true : false) : iface.device_up;
	let bstate = compute_bundle_state(iface, dev_up);
	let if_state = dev_up ? 'up' : ((gate_info && gate_info.mode) ? gate_info.mode : 'down');

	let links = [];
	let links_up = 0;

	for (let s in iface.slots) {
		if (s.state == ST_CARRYING || s.state == ST_CONNECTED)
			links_up++;

		let elapsed = (now != null && s.state_since != null && now >= s.state_since)
			? (now - s.state_since) : 0;

		let row = {
			slot: s.slot,
			key: s.key,
			server: s.server,
			state: s.state,
			for: elapsed
		};

		if (s.origin)
			row.origin = s.origin;
		if (s.transport)
			row.transport = s.transport;
		if (s.role)
			row.role = s.role;
		if (s.pid != null)
			row.pid = s.pid;
		if (s.joined === true)
			row.joined = true;
		else if (s.joined === false)
			row.joined = false;
		if (s.joined_by)
			row.joined_by = s.joined_by;
		if (s.draining)
			row.draining = true;

		// Preserve RX/TX across failed/retrying until entry leaves list.
		if (s.rx_bytes != null)
			row.rx_bytes = s.rx_bytes;
		if (s.tx_bytes != null)
			row.tx_bytes = s.tx_bytes;
		if (s.rx_packets != null)
			row.rx_packets = s.rx_packets;
		if (s.tx_packets != null)
			row.tx_packets = s.tx_packets;
		if (s.counted_for != null)
			row.counted_for = s.counted_for;
		if (s.hist_step_ms != null && s.hist) {
			row.hist_step_ms = s.hist_step_ms;
			row.hist = s.hist;
		}
		if (s.path_mru != null && (s.state == ST_CARRYING || s.state == ST_CONNECTED))
			row.path_mru = s.path_mru;
		if (s.pin && s.pin.dst && s.pin.dev) {
			let p = { dst: s.pin.dst, dev: s.pin.dev };
			if (s.pin.via)
				p.via = s.pin.via;
			row.pin = p;
		}
		if (s.last_event && s.last_event.code) {
			let ago = (now != null && s.last_event.at != null && now >= s.last_event.at)
				? (now - s.last_event.at) : null;
			let ev = {
				layer: s.last_event.layer || 'transport',
				code: s.last_event.code,
				permanent: s.last_event.permanent ? true : false
			};
			if (ago != null)
				ev.ago = ago;
			if (s.last_event.detail)
				ev.detail = s.last_event.detail;
			row.last_event = ev;
			// Backward-compatible alias for existing consumers.
			row.last_error = ev;
		}

		push(links, row);
	}

	let ipv6 = iface.ipv6;
	let ipv6_cause = iface.ipv6_cause;
	let dev_mtu = (dev_stats && dev_stats.mtu != null) ? dev_stats.mtu : iface.device_mtu;
	if (dev_up && ipv6 == 'ok' && dev_mtu != null && dev_mtu < IPV6_MIN_MTU) {
		ipv6 = 'mtu_too_small';
		ipv6_cause = 'peer';
	}

	let doc = {
		schema: SCHEMA,
		interface: iface.interface,
		up: dev_up,
		state: if_state,
		multilink: iface.multilink,
		bundle_state: bstate,
		links_configured: active_limit(iface),
		links_up: links_up,
		servers_ignored: iface.servers_ignored,
		pass: iface.pass_number
	};

	if (length(iface.slots) > active_limit(iface))
		doc.links_pool = length(iface.slots);
	if (iface.device)
		doc.device = iface.device;
	if (iface.bundle)
		doc.bundle = iface.bundle;
	if (iface.endpoint)
		doc.endpoint = iface.endpoint;
	if (iface.mtu != null)
		doc.mtu = iface.mtu;
	if (iface.link_mru != null)
		doc.link_mru = iface.link_mru;
	if (iface.mtu_slot != null) {
		doc.mtu_slot = iface.mtu_slot;
		if (iface.mtu_server)
			doc.mtu_server = iface.mtu_server;
	}
	if (dev_up && dev_mtu != null)
		doc.device_mtu = dev_mtu;
	if (iface.mtu_pending != null)
		doc.mtu_pending = iface.mtu_pending;
	if (ipv6) {
		doc.ipv6 = ipv6;
		if (ipv6_cause)
			doc.ipv6_cause = ipv6_cause;
		if (ipv6 == 'mtu_too_small' && ipv6_cause != 'peer' && iface.ipv6_need != null)
			doc.ipv6_need = iface.ipv6_need;
	}
	if (iface.route_pin != null)
		doc.route_pin = iface.route_pin;
	if (dev_up && dev_stats) {
		if (dev_stats.rx_bytes != null)
			doc.rx_bytes = dev_stats.rx_bytes;
		if (dev_stats.tx_bytes != null)
			doc.tx_bytes = dev_stats.tx_bytes;
		if (dev_stats.rx_packets != null)
			doc.rx_packets = dev_stats.rx_packets;
		if (dev_stats.tx_packets != null)
			doc.tx_packets = dev_stats.tx_packets;
	}
	if (gate_info && gate_info.obj)
		doc.gate = gate_info.obj;
	if (!dev_up && iface.last_error && iface.last_error.code) {
		let ago = (now != null && iface.last_error.at != null && now >= iface.last_error.at)
			? (now - iface.last_error.at) : null;
		let ie = {
			layer: iface.last_error.layer || 'transport',
			code: iface.last_error.code,
			permanent: iface.last_error.permanent ? true : false
		};
		if (ago != null)
			ie.ago = ago;
		if (iface.last_error.detail)
			ie.detail = iface.last_error.detail;
		doc.last_error = ie;
	}

	// Emit links last so compact-JSON stream consumers (hysteria-ppp-status)
	// can split interface metadata before '"links":[' cleanly.
	doc.links = links;

	return doc;
}

return {
	SCHEMA: SCHEMA,
	MAX_LINKS: MAX_LINKS,
	MP_OVERHEAD: MP_OVERHEAD,
	IPV6_MIN_MTU: IPV6_MIN_MTU,
	PASS_COOLDOWN_DOWN_SEC: PASS_COOLDOWN_DOWN_SEC,
	PASS_COOLDOWN_DEGRADED_SEC: PASS_COOLDOWN_DEGRADED_SEC,

	ST_IDLE: ST_IDLE,
	ST_CONNECTING: ST_CONNECTING,
	ST_CONNECTED: ST_CONNECTED,
	ST_CARRYING: ST_CARRYING,
	ST_RETRYING: ST_RETRYING,
	ST_FAILED: ST_FAILED,
	ST_REFUSED: ST_REFUSED,
	ST_BLOCKED: ST_BLOCKED,

	slot_key: slot_key,
	pppd_exit_error: pppd_exit_error,
	parse_floor_score: parse_floor_score,
	classify_attempt_failure: classify_attempt_failure,
	make_slot: make_slot,
	new_interface: new_interface,
	find_slot_by_key: find_slot_by_key,
	find_slot_by_index: find_slot_by_index,
	find_holder_slot: find_holder_slot,
	active_limit: active_limit,
	count_established: count_established,
	count_carrying: count_carrying,
	has_dial_in_flight: has_dial_in_flight,
	merge_server_list: merge_server_list,
	pick_fail_open_slot: pick_fail_open_slot,
	next_dial_decision: next_dial_decision,
	begin_next_pass: begin_next_pass,
	on_dial_start: on_dial_start,
	on_client_event: on_client_event,
	on_member_pppd_line: on_member_pppd_line,
	on_bundle_up: on_bundle_up,
	on_bundle_down: on_bundle_down,
	on_attempt_end: on_attempt_end,
	compute_bundle_state: compute_bundle_state,
	render_interface: render_interface
};
