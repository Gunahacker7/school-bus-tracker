#!/usr/bin/env python3
"""
qnx_bridge.py — School Bus Tracker <-> QNX BusSafe monitor bridge.

Forwards boarding-safety events from the tracker server to the QNX 8.0
`bussafe_monitor` service (BusSafe QNX hackathon entry) over its line-based
TCP protocol, and surfaces the monitor's end-of-route safety alerts back
into the tracker (GET /api/qnx/alerts, GET /api/qnx/status, and merged into
the alertFeed of GET /api/fleet responses).

Scope honesty: this is a BOARDING-safety bridge only. It mirrors the
tracker's boarding records into the monitor; it does not add any drop-off
tracking that the tracker itself does not have.

Event mapping (tracker -> monitor):
  route start (first boarding activity for a bus, roster taken from the
  synced fleetState)            -> STARTROUTE RTE-<bus> + ADDSTUDENT <id>...
  attendance status "boarded" (incl. QR scan / board-all reconciliation)
                                  -> BOARD <student_id>
  attendance status back to "waiting" for a student the monitor holds as
  ONBOARD (the tracker's check-out / un-board transition)
                                  -> ALIGHT <student_id>
  "/notifications" event type "trip_completed"
                                  -> ENDROUTE (safety sweep); ALERT lines
                                     are captured into the alert surface

Resilience contract: the bridge NEVER breaks the tracker. Every monitor
operation is timeout-guarded and wrapped; on failure the bridge logs,
backs off (circuit breaker), and the tracker keeps working exactly as
before. Connections are short-lived (one per operation batch) because the
monitor accepts many clients, but batches stay short-lived so a
stuck connection can never hold safety state hostage.

Configuration (environment variables only):
  BUSSAFE_BRIDGE_ENABLED  1/true/yes/on enables the bridge (default: off,
                          so stock tracker behaviour is unchanged)
  BUSSAFE_HOST            monitor host (default 127.0.0.1; with the QEMU
                          dev recipe this is the hostfwd to the guest)
  BUSSAFE_PORT            monitor port (default 14570, the QEMU hostfwd;
                          the guest itself listens on 4570)
  BUSSAFE_POLL_SECONDS    STATUS poll interval (default 5)
  BUSSAFE_SECRET          shared secret; when set, the bridge AUTHs on
                          every connection (monitor must have the same
                          BUSSAFE_SECRET). Never logged.
"""

import contextlib
import hashlib
import math
import os
import socket
import threading
import time

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

def _env_bool(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


ENABLED = _env_bool("BUSSAFE_BRIDGE_ENABLED")
HOST = os.environ.get("BUSSAFE_HOST", "127.0.0.1").strip() or "127.0.0.1"


def _env_int(name: str, default: int) -> int:
    # A typo'd env var must never crash the tracker at import time.
    try:
        return int(os.environ.get(name) or default)
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        value = float(os.environ.get(name) or default)
    except (TypeError, ValueError):
        return default
    # inf/nan from a typo'd env var must not disable polling forever.
    return value if math.isfinite(value) else default


PORT = _env_int("BUSSAFE_PORT", 14570)
if not 1 <= PORT <= 65535:
    PORT = 14570
POLL_SECONDS = min(3600.0, max(1.0, _env_float("BUSSAFE_POLL_SECONDS", 5.0)))
def _valid_secret(secret) -> bool:
    # Same rule as the monitor: 8-128 printable non-space chars. A
    # newline/space would inject extra protocol lines via AUTH.
    return (isinstance(secret, str) and 8 <= len(secret) <= 128
            and all(0x21 <= ord(ch) <= 0x7e for ch in secret))


SECRET = os.environ.get("BUSSAFE_SECRET", "").strip()
if SECRET and not _valid_secret(SECRET):
    print("[qnx-bridge] BUSSAFE_SECRET invalid (need 8-128 printable "
          "non-space chars); ignoring it", flush=True)
    SECRET = ""

CONNECT_TIMEOUT = 2.0     # seconds; QEMU slirp accepts then EOFs when down
BREAKER_SECONDS = 5.0     # after a failure, fail fast for this long
MAX_ALERTS = 50
MAX_LOG_LINES = 200
MAX_BUSES = 64
MAX_ROSTER = 512
MAX_EVENTS = 500
MAX_PENDING = 1024
PENDING_TTL_SECONDS = 1800.0   # stale non-ENDROUTE retries expire


def _token(raw) -> str:
    """Make an id safe for the monitor's whitespace-delimited protocol."""
    # Monitor ids are capped at 47 chars and it rejects longer ones.
    # Plain truncation/sanitising would re-merge distinct students who
    # share a 47-char prefix (or differ only by whitespace) into one
    # monitor record, so any transformed id gets a deterministic hash
    # suffix of the ORIGINAL id to stay unique within the cap.
    raw_s = str(raw)
    # Also strip anything outside the monitor's id charset (control /
    # ANSI / punctuation) so ids cannot inject into monitor logs.
    token = "".join(
        ch if (ch.isascii() and (ch.isalnum() or ch in "._-")) else "-"
        for ch in raw_s
    ).strip("-")
    # "." and ".." fit the charset but the monitor reserves them.
    if token == raw_s and 0 < len(token) <= 47 and token not in ("-", ".", ".."):
        return token
    digest = hashlib.sha1(raw_s.encode("utf-8")).hexdigest()[:8]
    base = (token[:38].rstrip("-") or "id")
    return f"{base}-{digest}"


# A literal id can equal another id's transformed token (e.g. raw
# "A B" -> "A-B-<hash>", and a second student literally named that):
# without a registry the two merge into one monitor record. Remember
# token ownership and re-hash a colliding literal id.
_TOKEN_OWNERS = {}
_TOKEN_LOCK = threading.Lock()
_TOKEN_REGISTRY_MAX = 8192


def _unique_token(raw) -> str:
    raw_s = str(raw)
    token = _token(raw_s)
    with _TOKEN_LOCK:
        owner = _TOKEN_OWNERS.get(token)
        if owner is None or owner == raw_s:
            if len(_TOKEN_OWNERS) < _TOKEN_REGISTRY_MAX:
                _TOKEN_OWNERS[token] = raw_s
            return token
        digest = hashlib.sha1(raw_s.encode("utf-8")).hexdigest()[:8]
        alt = f"{token[:38].rstrip('-')}-{digest}"
        n = 2
        while alt in _TOKEN_OWNERS and _TOKEN_OWNERS[alt] != raw_s:
            # Keep the alt token inside the monitor's 47-char cap even
            # for large n (a longer token would be rejected outright).
            base_len = max(1, 47 - len(digest) - len(str(n)) - 2)
            alt = f"{token[:base_len].rstrip('-')}-{digest}-{n}"
            n += 1
        if len(_TOKEN_OWNERS) < _TOKEN_REGISTRY_MAX:
            _TOKEN_OWNERS[alt] = raw_s
        return alt


# --------------------------------------------------------------------------
# Monitor client (short-lived connections, reply blocks end with ".")
# --------------------------------------------------------------------------

class MonitorUnavailable(Exception):
    pass


class MonitorClient:
    def __init__(self, host: str, port: int, secret: str = None):
        self.host = host
        self.port = port
        self.secret = SECRET if secret is None else secret
        self._down_until = 0.0
        # Serialise wire batches: poll STATUS (now outside the bridge
        # state lock) must not interleave with an observe batch and
        # snapshot a half-applied route start.
        self._wire_lock = threading.Lock()

    def run(self, commands):
        """Run a batch of commands on one fresh connection.

        Returns a list of reply blocks (each a list of lines). Raises
        MonitorUnavailable on any transport problem.
        """
        with self._wire_lock:
            return self._run_locked(commands)

    def _run_locked(self, commands):
        if time.monotonic() < self._down_until:
            raise MonitorUnavailable("circuit breaker open")
        sock = None
        try:
            sock = socket.create_connection(
                (self.host, self.port), timeout=CONNECT_TIMEOUT
            )
            sock.settimeout(CONNECT_TIMEOUT)
            buf = bytearray()
            deadline = time.monotonic() + min(60.0, 10.0 + len(commands) * 0.05)
            greeting = self._read_block(sock, buf, deadline)
            parts = greeting[0].split() if greeting else []
            if len(parts) < 3 or parts[0] != "BUSSAFE" or parts[2] != "READY":
                raise MonitorUnavailable(f"bad greeting: {greeting!r}")
            try:
                major = int(parts[1].split(".")[0])
            except ValueError:
                raise MonitorUnavailable(f"bad greeting version: {greeting!r}")
            if major != 1:
                raise MonitorUnavailable(
                    f"unsupported monitor protocol version {parts[1]}")
            if self.secret and "AUTH_REQUIRED" not in greeting[0]:
                # Bridge configured with a secret but monitor does not
                # demand AUTH: wrong monitor / secret not set there.
                # Fail loudly instead of running unauthenticated.
                raise MonitorUnavailable(
                    "BUSSAFE_SECRET set but monitor greeting lacks "
                    "AUTH_REQUIRED (secret mismatch / wrong monitor)")
            if "AUTH_REQUIRED" in greeting[0] and not self.secret:
                raise MonitorUnavailable(
                    "monitor requires AUTH but BUSSAFE_SECRET is not set")
            if self.secret and not _valid_secret(self.secret):
                raise MonitorUnavailable("invalid BUSSAFE_SECRET format")
            if self.secret:
                # AUTH even if the greeting does not demand it: a
                # secret mismatch must fail loudly here, not silently
                # run unauthenticated against the wrong monitor.
                sock.sendall(f"AUTH {self.secret}\n".encode("utf-8"))
                auth = self._read_block(sock, buf, deadline)
                if auth != ["OK AUTHENTICATED"]:
                    raise MonitorUnavailable("monitor AUTH failed")
            blocks = []
            for cmd in commands:
                sock.sendall((cmd + "\n").encode("utf-8"))
                blocks.append(self._read_block(sock, buf, deadline))
            return blocks
        except MonitorUnavailable:
            self._down_until = time.monotonic() + BREAKER_SECONDS
            raise
        except (OSError, ValueError) as exc:
            self._down_until = time.monotonic() + BREAKER_SECONDS
            raise MonitorUnavailable(str(exc)) from exc
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    @staticmethod
    def _read_block(sock, buf, deadline=None):
        # Raw recv loop, not buffered readline(): readline loops on recv
        # internally, so a no-newline drip-feed (1 byte / 1.9 s) never
        # returns to a deadline check and holds the bridge lock for
        # hours. Here every recv is capped by the remaining deadline.
        lines = []
        total = 0
        while True:
            while b"\n" not in buf:
                if len(lines) > 2000 or total > 262144:
                    raise MonitorUnavailable("reply block too large")
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise MonitorUnavailable("reply deadline exceeded")
                    sock.settimeout(min(CONNECT_TIMEOUT, remaining))
                chunk = sock.recv(4096)
                if not chunk:
                    raise MonitorUnavailable("monitor closed the connection")
                total += len(chunk)
                buf += chunk
            raw, _, rest = bytes(buf).partition(b"\n")
            del buf[:]
            buf += rest
            line = raw.rstrip(b"\r").decode("utf-8", "replace")
            if line == ".":
                return lines
            lines.append(line)


# --------------------------------------------------------------------------
# Bridge
# --------------------------------------------------------------------------

class QnxBridge:
    def __init__(self, client: MonitorClient):
        self.client = client
        self.lock = threading.RLock()
        # bus_id -> {"route_id", "active", "students": {sid: monitor-state},
        #            "tracker_status": {sid: tracker-status},
        #            "names": {sid: display name}, "absent": set(sid)}
        self.buses = {}
        self.alerts = []          # alertFeed-shaped dicts, newest last
        self.last_status = {}     # bus_id -> STATUS snapshot dict
        self.connected = False
        self.pending = []         # (op, bus_id, sid, queued_at) retries
        self.log_lines = []
        self._poll_started = False
        self._status_cache = None   # last built status_payload (readers
                                    # must not block behind a network batch)

    @contextlib.contextmanager
    def _try_lock(self, timeout=0.25):
        # Bounded wait for read surfaces: a writer batch can hold the
        # state lock for a whole monitor round-trip (deadline-capped,
        # but still seconds when the monitor is drip-feeding), and a
        # tracker HTTP read must never queue behind it unboundedly.
        acquired = self.lock.acquire(timeout=timeout)
        try:
            yield acquired
        finally:
            if acquired:
                self.lock.release()

    # -- logging -----------------------------------------------------------
    def log(self, message: str) -> None:
        line = f"[qnx-bridge] {message}"
        try:
            print(line, flush=True)
        except (BrokenPipeError, OSError):
            pass   # stdout gone must not kill the poll thread
        self.log_lines.append(line)
        if len(self.log_lines) > MAX_LOG_LINES:
            del self.log_lines[: len(self.log_lines) - MAX_LOG_LINES]

    # -- reply validation --------------------------------------------------
    @staticmethod
    def _reply_exact(block, *tokens) -> bool:
        # Exact token match, never prefix: "OK BOARDED S1" is a prefix of
        # the reply for S10, and accepting it would mark the wrong
        # student onboard.
        return any(l.split() == list(tokens) for l in block)

    @staticmethod
    def _addstudent_state(block, sid):
        for line in block:
            parts = line.split()
            if len(parts) == 3 and parts[0] == "OK" and parts[2] == sid \
                    and parts[1] in ("EXPECTED", "ONBOARD", "ALIGHTED", "ABSENT"):
                return parts[1]
        return None

    def _note_warn(self, bus_id: str, blocks) -> None:
        # WARN STATE_NOT_PERSISTED means the event is in monitor memory
        # only: a restart loses it. Never swallow it as plain success.
        if any("WARN STATE_NOT_PERSISTED" in l for block in blocks for l in block):
            self.log(f"monitor state NOT persisted (bus {bus_id}) -- restart would lose events")
            bus = self.buses.get(bus_id)
            if bus is not None and bus.get("warn_alerted"):
                return   # once per route: WARN spam evicts real alerts
            if bus is not None:
                bus["warn_alerted"] = True
            self._record_alert(bus_id, "STATE_NOT_PERSISTED", "-")

    # -- roster / state helpers --------------------------------------------
    def _bus(self, bus_id: str) -> dict:
        if len(str(bus_id)) > 64:
            raise ValueError("bus id too long")
        bus = self.buses.get(bus_id)
        if bus is None and len(self.buses) >= MAX_BUSES:
            raise ValueError("too many buses")
        if bus is None:
            bus = {
                "route_id": _unique_token(f"RTE-{bus_id}"),
                "active": False,
                "students": {},
                "tracker_status": {},
                "names": {},
                "absent": set(),
                "swept": False,
                "warn_alerted": False,
            }
            self.buses[bus_id] = bus
        return bus

    def _ingest_fleet_state(self, bus_id: str, fleet_state) -> None:
        """Refresh the roster cache from a synced fleetState payload."""
        if not isinstance(fleet_state, dict):
            return
        by_bus = fleet_state.get("fleetStateByBus")
        stops = None
        if isinstance(by_bus, dict):
            if isinstance(by_bus.get(bus_id), dict):
                stops = by_bus[bus_id].get("busStops")
            # A per-bus payload with no entry for this bus must not fall
            # back to the top-level stops, which may be another bus's
            # roster -- that would register the wrong students.
        else:
            stops = fleet_state.get("busStops")
        if not isinstance(stops, list):
            return
        bus = self._bus(bus_id)
        transitions = []   # applied after the full roster is ingested,
        # so a route started by the first transition already knows
        # every student (otherwise later roster entries never register
        # as EXPECTED and NEVER_BOARDED alerts are lost).
        seen = 0
        seen_sids = set()
        for stop in stops[:MAX_ROSTER]:
            if not isinstance(stop, dict):
                continue
            roster = stop.get("roster")
            if not isinstance(roster, list):
                continue
            for student in roster[:MAX_ROSTER]:
                seen += 1
                if seen > MAX_ROSTER:
                    break
                if not isinstance(student, dict) or "id" not in student:
                    continue
                sid = _unique_token(student["id"])
                seen_sids.add(sid)
                if student.get("name"):
                    bus["names"][sid] = "".join(
                        ch for ch in str(student["name"])[:80]
                        if ch.isprintable()
                    )
                status = str(student.get("status") or "")
                previous = bus["tracker_status"].get(sid)
                bus["tracker_status"][sid] = status
                if status == "absent":
                    bus["absent"].add(sid)
                elif status in ("waiting", "boarded"):
                    bus["absent"].discard(sid)
                # Snapshot reconciliation: a status flip observed in the
                # synced state is a real boarding transition (covers the
                # board-all-at-stop flow, which carries no student ids).
                if previous != status:
                    if status == "boarded" and previous in (None, "waiting", "absent"):
                        transitions.append(("board", sid))
                    elif previous == "boarded" and status in ("waiting", "absent"):
                        transitions.append(("alight", sid))
                    elif status == "absent":
                        transitions.append(("absent", sid))
                    elif previous == "absent" and status == "waiting":
                        transitions.append(("expected", sid))
        # The synced roster is authoritative: a student removed from it
        # must not stay in tracker_status forever, or every later route
        # re-registers them EXPECTED and fires a false NEVER_BOARDED.
        # (Only prune on a non-empty roster, so a partial/empty sync
        # cannot wipe the known roster.)
        if seen_sids:
            for cache in (bus["tracker_status"], bus["names"]):
                for sid in list(cache):
                    if sid not in seen_sids:
                        del cache[sid]
            bus["absent"] &= seen_sids
        if transitions:
            bus["swept"] = False
        for op, sid in transitions:
            if op == "board":
                self._board(bus_id, sid)
            elif op == "alight":
                self._alight(bus_id, sid)
            elif op == "absent":
                self._sync_absent(bus_id, sid)
            else:
                self._sync_expected(bus_id, sid)
        # Students who join the roster after the route started must
        # still register as EXPECTED, or NEVER_BOARDED misses them.
        if bus["active"]:
            missing = [
                sid for sid in bus["tracker_status"]
                if sid not in bus["students"]
            ]
            if missing:
                try:
                    if not self._route_owned(bus_id):
                        # Monitor route is another bus's (or gone):
                        # ADDSTUDENT would register our students on
                        # the wrong route. Clear stale flag and let
                        # the next board/end re-ensure our route.
                        self.log(f"late roster register skipped for bus "
                                 f"{bus_id}: route not owned")
                        return
                    blocks = self.client.run(
                        [f"ADDSTUDENT {sid}" for sid in missing])
                    self._note_warn(bus_id, blocks)
                    for sid, block in zip(missing, blocks):
                        state = self._addstudent_state(block, sid)
                        if state in ("EXPECTED", "ONBOARD", "ALIGHTED", "ABSENT"):
                            bus["students"][sid] = state
                        else:
                            self.log(f"late ADDSTUDENT {sid} rejected: {block}")
                    for sid in missing:
                        if (sid in bus["absent"]
                                and bus["students"].get(sid) == "EXPECTED"):
                            self._sync_absent(bus_id, sid)
                    # A late-registered student the tracker already holds
                    # as boarded must BOARD, not sit EXPECTED (which would
                    # report NEVER_BOARDED for a child on the bus).
                    for sid in missing:
                        if (bus["tracker_status"].get(sid) == "boarded"
                                and bus["students"].get(sid) == "EXPECTED"):
                            self._board(bus_id, sid)
                except MonitorUnavailable as exc:
                    self.connected = False
                    self.log(f"late roster register failed: {exc}")

    # -- monitor operations --------------------------------------------------
    def _prune_pending(self) -> None:
        now = time.monotonic()
        kept = []
        for item in self.pending:
            op = item[0]
            queued_at = item[3] if len(item) > 3 else now
            if op != "end" and now - queued_at > PENDING_TTL_SECONDS:
                self.log(f"pending {item[:3]} expired after "
                         f"{PENDING_TTL_SECONDS:.0f}s, dropping stale retry")
            else:
                kept.append(item)
        self.pending = kept

    def _queue(self, op: str, bus_id: str, sid: str = "") -> None:
        self._prune_pending()
        item = (op, bus_id, sid, time.monotonic())
        # Dedupe only consecutive repeats: BOARD -> ALIGHT -> BOARD for
        # the same student while the monitor is down is a real sequence,
        # and collapsing it leaves the monitor in the wrong final state.
        if self.pending and self.pending[-1][:3] == item[:3]:
            return
        if len(self.pending) >= MAX_PENDING:
            if op == "end":
                # The sweep is the safety-critical op: evict the oldest
                # non-end item rather than dropping ENDROUTE silently.
                for i, (queued_op, _b, _s, _t) in enumerate(self.pending):
                    if queued_op != "end":
                        dropped = self.pending.pop(i)
                        self.log(f"pending queue full, evicted {dropped} for ENDROUTE")
                        break
                else:
                    self.log("pending queue full of ENDROUTE ops, DROPPING end")
                    self._record_alert(bus_id, "SWEEP_FAILED", "-")
                    return
            else:
                self.log(f"pending queue full, DROPPING {item} -- safety event lost")
                return
        self.pending.append(item)

    def _has_pending(self, bus_id: str, sid: str = None) -> bool:
        self._prune_pending()
        return any(
            b == bus_id and (sid is None or s == sid)
            for _op, b, s, _t in self.pending
        )

    def _monitor_route_id(self):
        """Route id the monitor currently holds, or None if inactive.

        Raises MonitorUnavailable on transport failure. The bridge's
        per-bus `active` flag can go stale (monitor restart, another
        bus taking the single route); acting on it blindly would BOARD
        into -- or ENDROUTE -- another bus's route.
        """
        lines = self.client.run(["STATUS"])[0]
        for line in lines:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "ROUTE":
                return None if parts[1] == "NONE" else parts[1]
        return None

    def _route_owned(self, bus_id: str) -> bool:
        """True if the monitor's active route is this bus's route.

        On mismatch the stale active flag is cleared. Raises
        MonitorUnavailable if the monitor cannot be asked.
        """
        bus = self._bus(bus_id)
        owned = self._monitor_route_id() == bus["route_id"]
        if not owned:
            bus["active"] = False
        return owned

    def _drain_pending(self) -> None:
        # Retry operations that failed while the monitor was down, so a
        # BOARD/ALIGHT/ENDROUTE is never silently lost. Failures
        # re-queue themselves for the next poll.
        self._prune_pending()
        pending, self.pending = self.pending, []
        for op, bus_id, sid, _queued_at in pending:
            try:
                if op == "board":
                    self._board(bus_id, sid)
                elif op == "alight":
                    self._alight(bus_id, sid)
                elif op == "end":
                    self._end_route(bus_id)
                elif op == "absent":
                    self._sync_absent(bus_id, sid)
                elif op == "expected":
                    self._sync_expected(bus_id, sid)
            except Exception as exc:
                # Never let one poisoned item drop the remaining
                # queued safety events (pending was already cleared).
                self.log(f"pending {op} {sid} (bus {bus_id}) failed: {exc!r}")

    def _ensure_route(self, bus_id: str) -> bool:
        bus = self._bus(bus_id)
        if bus["active"]:
            return True
        commands = [f"STARTROUTE {bus['route_id']}"]
        roster = list(bus["tracker_status"])
        for sid in roster:
            commands.append(f"ADDSTUDENT {sid}")
        absent_roster = [sid for sid in roster if sid in bus["absent"]]
        for sid in absent_roster:
            commands.append(f"MARKABSENT {sid}")
        try:
            blocks = self.client.run(commands)
        except MonitorUnavailable as exc:
            self.connected = False
            self.log(f"route start for bus {bus_id} deferred (monitor down: {exc})")
            return False
        self.connected = True
        self._note_warn(bus_id, blocks)
        started = self._reply_exact(blocks[0], "OK", "ROUTE_STARTED", bus["route_id"])
        if not started:
            # Monitor may have restarted mid-route and restored OUR
            # route from its state file: adopt it instead of wedging.
            try:
                status = self.client.run(["STATUS"])[0]
            except MonitorUnavailable:
                status = []
            if any(l == f"ROUTE {bus['route_id']} ACTIVE" for l in status):
                bus["active"] = True
                bus["warn_alerted"] = False
                for line in status:
                    parts = line.split()
                    if len(parts) == 3 and parts[0] == "STUDENT":
                        bus["students"][parts[1]] = parts[2]
                self.log(f"adopted restored route {bus['route_id']} after monitor restart")
                self._reconcile_adopted(bus_id)
                return True
            # Another bus may own the monitor's single active route.
            self.log(f"route start for bus {bus_id} not accepted: {blocks[0]}")
            return False
        bus["active"] = True
        bus["warn_alerted"] = False
        prior = dict(bus["students"])
        for sid, block in zip(roster, blocks[1:]):
            state = self._addstudent_state(block, sid)
            if state in ("EXPECTED", "ONBOARD", "ALIGHTED", "ABSENT"):
                bus["students"][sid] = state
            else:
                self.log(f"ADDSTUDENT {sid} rejected at route start: {block}")
        for sid, block in zip(absent_roster, blocks[1 + len(roster):]):
            if self._reply_exact(block, "OK", "ABSENT", sid):
                bus["students"][sid] = "ABSENT"
            else:
                self.log(f"MARKABSENT {sid} rejected at route start: {block}")
        self._restore_fresh_states(bus_id, roster, prior)
        self.log(f"route {bus['route_id']} started, roster {roster}")
        return True

    def _restore_fresh_states(self, bus_id, roster, prior):
        """Replay known boarding state onto a freshly started route.

        Route loss + fresh STARTROUTE (monitor restart without state)
        otherwise resets everyone to EXPECTED: boarded children would
        false-alert NEVER_BOARDED and still-onboard children would be
        missed. Mirror the adopt path: re-BOARD tracker-boarded,
        restore ALIGHTED (BOARD+ALIGHT) for previously alighted /
        previously onboard now waiting. ABSENT already MARKABSENTed.
        """
        bus = self._bus(bus_id)
        commands = []
        for sid in roster:
            if bus["students"].get(sid) != "EXPECTED":
                continue
            status = bus["tracker_status"].get(sid)
            if status == "boarded":
                commands.append(("board", sid, f"BOARD {sid}"))
            elif prior.get(sid) in ("ALIGHTED", "ONBOARD"):
                commands.append(("board", sid, f"BOARD {sid}"))
                commands.append(("alight", sid, f"ALIGHT {sid}"))
        if not commands:
            return
        try:
            blocks = self.client.run([c for _o, _s, c in commands])
        except MonitorUnavailable as exc:
            self.connected = False
            for op, sid, _c in commands:
                self._queue(op, bus_id, sid)
            self.log(f"fresh-route state restore queued: {exc}")
            return
        self._note_warn(bus_id, blocks)
        for (op, sid, _c), block in zip(commands, blocks):
            if op == "board" and (
                    self._reply_exact(block, "OK", "BOARDED", sid)
                    or self._reply_exact(block, "ERR", "ALREADY_ONBOARD", sid)):
                if bus["students"].get(sid) != "ALIGHTED":
                    bus["students"][sid] = "ONBOARD"
            elif op == "alight" and (
                    self._reply_exact(block, "OK", "ALIGHTED", sid)
                    or self._reply_exact(block, "ERR", "NOT_ONBOARD", sid)):
                bus["students"][sid] = "ALIGHTED"
            else:
                self.log(f"fresh restore {op} {sid} unexpected: {block}")

    def _reconcile_adopted(self, bus_id: str) -> None:
        """Reconcile tracker roster against an adopted restored route.

        The ADDSTUDENT/MARKABSENT batch that discovered the restored
        route was rejected wholesale, so absent students would stay
        EXPECTED (false NEVER_BOARDED) and boarded students would
        never BOARD unless reconciled here.
        """
        bus = self._bus(bus_id)
        commands = []   # (op, sid, command)
        for sid in bus["tracker_status"]:
            if sid not in bus["students"]:
                commands.append(("add", sid, f"ADDSTUDENT {sid}"))
        for sid in bus["tracker_status"]:
            state = bus["students"].get(sid)
            if sid in bus["absent"] and state in (None, "EXPECTED"):
                commands.append(("absent", sid, f"MARKABSENT {sid}"))
            elif (bus["tracker_status"].get(sid) == "boarded"
                    and state in (None, "EXPECTED")):
                commands.append(("board", sid, f"BOARD {sid}"))
        if not commands:
            return
        try:
            blocks = self.client.run([cmd for _op, _sid, cmd in commands])
        except MonitorUnavailable as exc:
            self.connected = False
            for op, sid, _cmd in commands:
                if op in ("absent", "board"):
                    self._queue(op, bus_id, sid)
            self.log(f"adopt reconcile deferred, queued: {exc}")
            return
        self.connected = True
        self._note_warn(bus_id, blocks)
        for (op, sid, _cmd), block in zip(commands, blocks):
            if op == "add":
                state = self._addstudent_state(block, sid)
                if state in ("EXPECTED", "ONBOARD", "ALIGHTED", "ABSENT"):
                    bus["students"][sid] = state
            elif op == "absent" and self._reply_exact(block, "OK", "ABSENT", sid):
                bus["students"][sid] = "ABSENT"
            elif op == "board" and (
                    self._reply_exact(block, "OK", "BOARDED", sid)
                    or self._reply_exact(block, "ERR", "ALREADY_ONBOARD", sid)):
                bus["students"][sid] = "ONBOARD"
            else:
                self.log(f"adopt reconcile {op} {sid} unexpected reply: {block}")

    def _sync_absent(self, bus_id: str, sid: str) -> None:
        bus = self._bus(bus_id)
        bus["absent"].add(sid)
        if not bus["active"]:
            return   # route start registers + marks absent students
        if self._has_pending(bus_id, sid):
            self._queue("absent", bus_id, sid)
            return
        if bus["students"].get(sid) in ("ABSENT", "ONBOARD", "ALIGHTED"):
            return   # monitor rejects absent while onboard/alighted
        try:
            if not self._route_owned(bus_id):
                self._queue("absent", bus_id, sid)
                return
            blocks = self.client.run([f"MARKABSENT {sid}"])
        except MonitorUnavailable as exc:
            self.connected = False
            self._queue("absent", bus_id, sid)
            self.log(f"MARKABSENT {sid} (bus {bus_id}) failed, queued: {exc}")
            return
        self.connected = True
        self._note_warn(bus_id, blocks)
        reply = blocks[0]
        if self._reply_exact(reply, "OK", "ABSENT", sid):
            bus["students"][sid] = "ABSENT"
        elif any("NO_ROUTE" in l for l in reply):
            bus["active"] = False
            self._queue("absent", bus_id, sid)
        else:
            self.log(f"MARKABSENT {sid} (bus {bus_id}) unexpected reply: {reply}")

    def _sync_expected(self, bus_id: str, sid: str) -> None:
        # Register (or un-absent) a student on the active route.
        bus = self._bus(bus_id)
        bus["absent"].discard(sid)
        if not bus["active"]:
            return
        if self._has_pending(bus_id, sid):
            self._queue("expected", bus_id, sid)
            return
        if bus["students"].get(sid) in ("EXPECTED", "ONBOARD", "ALIGHTED"):
            return
        try:
            if not self._route_owned(bus_id):
                self._queue("expected", bus_id, sid)
                return
            blocks = self.client.run([f"ADDSTUDENT {sid}"])
        except MonitorUnavailable as exc:
            self.connected = False
            self._queue("expected", bus_id, sid)
            self.log(f"ADDSTUDENT {sid} (bus {bus_id}) failed, queued: {exc}")
            return
        self.connected = True
        self._note_warn(bus_id, blocks)
        reply = blocks[0]
        state = self._addstudent_state(reply, sid)
        if state in ("EXPECTED", "ONBOARD", "ALIGHTED", "ABSENT"):
            bus["students"][sid] = state
        elif any("NO_ROUTE" in l for l in reply):
            bus["active"] = False
            self._queue("expected", bus_id, sid)
        else:
            self.log(f"ADDSTUDENT {sid} (bus {bus_id}) unexpected reply: {reply}")

    def _board(self, bus_id: str, sid: str) -> None:
        bus = self._bus(bus_id)
        bus["swept"] = False
        if self._has_pending(bus_id, sid):
            # Preserve event order behind queued ops for this student.
            self._queue("board", bus_id, sid)
            return
        if bus["students"].get(sid) == "ONBOARD" and bus["active"]:
            return
        if bus["active"]:
            try:
                self._route_owned(bus_id)   # clears stale active flag
            except MonitorUnavailable as exc:
                self.connected = False
                self._queue("board", bus_id, sid)
                self.log(f"BOARD {sid} (bus {bus_id}) route check failed, queued: {exc}")
                return
        if not self._ensure_route(bus_id):
            self._queue("board", bus_id, sid)
            return
        try:
            blocks = self.client.run([f"BOARD {sid}"])
        except MonitorUnavailable as exc:
            self.connected = False
            self._queue("board", bus_id, sid)
            self.log(f"BOARD {sid} (bus {bus_id}) failed, queued: {exc}")
            return
        self.connected = True
        self._note_warn(bus_id, blocks)
        reply = blocks[0]
        if self._reply_exact(reply, "OK", "BOARDED", sid):
            bus["students"][sid] = "ONBOARD"
            self.log(f"BOARD {sid} (bus {bus_id}) -> monitor OK")
        elif self._reply_exact(reply, "ERR", "ALREADY_ONBOARD", sid):
            bus["students"][sid] = "ONBOARD"
        elif any("NO_ROUTE" in line for line in reply):
            # Monitor restarted and lost the route: never drop the
            # boarding event -- requeue it behind a fresh route start.
            bus["active"] = False
            self._queue("board", bus_id, sid)
            self.log(f"BOARD {sid} (bus {bus_id}) NO_ROUTE, queued for route restart")
        else:
            self.log(f"BOARD {sid} (bus {bus_id}) unexpected reply: {reply}")

    def _alight(self, bus_id: str, sid: str) -> None:
        bus = self._bus(bus_id)
        if self._has_pending(bus_id, sid):
            # e.g. BOARD queued while monitor down, then check-out:
            # queue ALIGHT behind it instead of dropping it because the
            # bridge does not yet hold the student as ONBOARD.
            self._queue("alight", bus_id, sid)
            return
        if bus["students"].get(sid) != "ONBOARD":
            return
        if bus["active"]:
            try:
                self._route_owned(bus_id)   # clears stale active flag
            except MonitorUnavailable as exc:
                self.connected = False
                self._queue("alight", bus_id, sid)
                self.log(f"ALIGHT {sid} (bus {bus_id}) route check failed, queued: {exc}")
                return
        if not bus["active"] and not self._ensure_route(bus_id):
            # Route was lost (monitor restart): recreate/adopt it first,
            # otherwise ALIGHT gets NO_ROUTE and requeues forever.
            self._queue("alight", bus_id, sid)
            return
        try:
            blocks = self.client.run([f"ALIGHT {sid}"])
        except MonitorUnavailable as exc:
            self.connected = False
            self._queue("alight", bus_id, sid)
            self.log(f"ALIGHT {sid} (bus {bus_id}) failed, queued: {exc}")
            return
        self.connected = True
        self._note_warn(bus_id, blocks)
        reply = blocks[0]
        if self._reply_exact(reply, "OK", "ALIGHTED", sid):
            bus["students"][sid] = "ALIGHTED"
            self.log(f"ALIGHT {sid} (bus {bus_id}) -> monitor OK")
        elif self._reply_exact(reply, "ERR", "NOT_ONBOARD", sid):
            bus["students"][sid] = "ALIGHTED"
        elif any("NO_ROUTE" in line for line in reply):
            bus["active"] = False
            self._queue("alight", bus_id, sid)
            self.log(f"ALIGHT {sid} (bus {bus_id}) NO_ROUTE, queued for route restart")
        else:
            self.log(f"ALIGHT {sid} (bus {bus_id}) unexpected reply: {reply}")

    def _end_route(self, bus_id: str) -> None:
        bus = self._bus(bus_id)
        if any(op == "end" and b == bus_id for op, b, _s, _t in self.pending):
            return
        if self._has_pending(bus_id):
            # Queued BOARD/ALIGHT must land before the sweep; ending now
            # would let a stale queued BOARD start a ghost route after
            # the trip is over.
            self._queue("end", bus_id)
            return
        if not bus["active"]:
            if bus.get("swept") or not bus["tracker_status"]:
                return
            # No-show trip: nobody boarded, so no BOARD ever started
            # the route -- without this the NEVER_BOARDED sweep
            # silently never fires. Start it now, then sweep.
            if not self._ensure_route(bus_id):
                self._queue("end", bus_id)
                return
        try:
            owner = self._monitor_route_id()
            if owner is not None and owner != bus["route_id"]:
                # Another bus's route: never ENDROUTE blindly -- that
                # would end the other bus's route and alert-loop.
                bus["active"] = False
                self._record_alert(bus_id, "SWEEP_FAILED", "-")
                self.log(f"ENDROUTE {bus['route_id']} not sent: monitor route mismatch")
                bus["students"] = {}
                return
            # owner == ours: normal sweep. owner is None: the sweep
            # may already have run and its reply been lost -- ENDROUTE
            # is idempotent on the monitor and replays the persisted
            # sweep, so retrying captures the alerts instead of
            # alerting SWEEP_FAILED and losing them.
            blocks = self.client.run(["ENDROUTE"])
        except MonitorUnavailable as exc:
            self.connected = False
            self._queue("end", bus_id)
            self.log(f"ENDROUTE (bus {bus_id}) failed, queued: {exc}")
            return
        self.connected = True
        self._note_warn(bus_id, blocks)
        reply = blocks[0]
        if not self._reply_exact(reply, "OK", "ROUTE_ENDED", bus["route_id"]):
            # Sweep did not run (e.g. monitor restarted and lost the
            # route): never silently clear state as if it had.
            self._record_alert(bus_id, "SWEEP_FAILED", "-")
            self.log(f"ENDROUTE {bus['route_id']} not confirmed: {reply}")
            if any("NO_ROUTE" in l or l.startswith("OK ROUTE_ENDED")
                   for l in reply):
                # No route, or a different route already ended: retrying
                # would only re-alert every poll. Clear and stop.
                bus["active"] = False
                bus["students"] = {}
            else:
                self._queue("end", bus_id)
            return
        bus["active"] = False
        captured = 0
        for line in reply:
            parts = line.split()
            if len(parts) == 3 and parts[0] == "ALERT":
                kind, sid = parts[1], parts[2]
                self._record_alert(bus_id, kind, sid)
                captured += 1
        replay = " (replayed sweep)" if "REPLAY 1" in reply else ""
        self.log(
            f"ENDROUTE {bus['route_id']} -> sweep captured {captured} "
            f"alert(s){replay}: {reply}"
        )
        bus["students"] = {}
        bus["swept"] = True

    def _record_alert(self, bus_id: str, kind: str, sid: str) -> None:
        if any(a.get("busId") == bus_id and a.get("kind") == kind
               and a.get("studentId") == sid for a in self.alerts):
            return   # dedupe at record: repeats must not evict real alerts
        bus = self._bus(bus_id)
        name = bus["names"].get(sid, sid)
        if kind == "STILL_ONBOARD":
            text = (
                f"🚌 QNX BusSafe: {name} ({sid}) is still on board Bus {bus_id} "
                "at trip end — check the bus now."
            )
        elif kind == "NEVER_BOARDED":
            text = (
                f"🚌 QNX BusSafe: {name} ({sid}) never boarded Bus {bus_id} "
                "on this trip — verify with the stop / parent."
            )
        elif kind == "STATE_NOT_PERSISTED":
            text = (
                f"🚌 QNX BusSafe: monitor could not save safety state for "
                f"Bus {bus_id} — a monitor restart would lose boarding "
                "events. Check the monitor state disk now."
            )
        elif kind == "SWEEP_FAILED":
            text = (
                f"🚌 QNX BusSafe: end-of-route safety sweep for Bus {bus_id} "
                "was NOT confirmed by the monitor — check the bus manually now."
            )
        else:
            text = f"🚌 QNX BusSafe alert {kind}: {name} ({sid}), Bus {bus_id}."
        self.alerts.append(
            {
                "time": time.strftime("%I:%M %p"),
                "type": "urgent",
                "text": text,
                "school": "",
                "pinned": True,
                "source": "qnx-bussafe",
                "busId": bus_id,
                "studentId": sid,
                "kind": kind,
            }
        )
        if len(self.alerts) > MAX_ALERTS:
            del self.alerts[: len(self.alerts) - MAX_ALERTS]

    # -- entry point used by server.py ---------------------------------------
    def observe_request(self, path: str, body) -> None:
        """Observe one tracker POST (sync batch or direct endpoint call).

        Never raises: any problem is logged and swallowed so the tracker
        request path is unaffected.
        """
        if not isinstance(body, dict):
            return
        try:
            with self.lock:
                bus_id = str(body.get("activeBusId") or body.get("busId") or "12")
                # Roster first: a route start triggered by the events below
                # can only register students the bridge already knows from
                # the synced fleetState. (An earlier revision ingested after
                # the events and started the route with an empty roster —
                # caught by the Day 2 bridge e2e test, see DAY2-BRIDGE-LOG.)
                # Snapshot reconciliation is state-guarded, and the explicit
                # events are replayed afterwards, so ordering stays correct.
                if "fleetState" in body:
                    self._ingest_fleet_state(bus_id, body.get("fleetState"))
                events = body.get("events")
                if isinstance(events, list) and events:
                    for event in events[:MAX_EVENTS]:
                        try:
                            self._observe_event(bus_id, event)
                        except Exception as exc:
                            # One bad event (e.g. over-long bus id)
                            # must not kill the rest of the batch.
                            self.log(f"observe_event swallowed error: {exc!r}")
                elif path in ("/api/attendance", "/api/notifications"):
                    # Direct endpoint post: the body itself is the event.
                    try:
                        self._observe_event(
                            bus_id,
                            {"endpoint": path[len("/api"):], "payload": body},
                        )
                    except Exception as exc:
                        self.log(f"observe_event swallowed error: {exc!r}")
        except Exception as exc:  # the bridge must never break the tracker
            self.log(f"observe_request swallowed error: {exc!r}")

    def _observe_event(self, default_bus_id: str, event) -> None:
        if not isinstance(event, dict):
            return
        endpoint = str(event.get("endpoint") or "")
        payload = event.get("payload")
        if not isinstance(payload, dict):
            return
        bus_id = str(event.get("busId") or payload.get("busId") or default_bus_id)
        if endpoint == "/attendance":
            action = str(payload.get("action") or "")
            sid_raw = payload.get("studentId")
            status = str(payload.get("status") or "")
            if action == "add_student" and sid_raw:
                sid = _unique_token(sid_raw)
                bus = self._bus(bus_id)
                bus["tracker_status"].setdefault(sid, "waiting")
                if payload.get("name"):
                    bus["names"][sid] = "".join(
                        ch for ch in str(payload["name"])[:80]
                        if ch.isprintable()
                    )
                if bus["active"] and sid not in bus["students"]:
                    # Added mid-route: register now, or NEVER_BOARDED
                    # can never fire for this student.
                    if sid in bus["absent"]:
                        self._sync_absent(bus_id, sid)
                    else:
                        self._sync_expected(bus_id, sid)
                return
            if not sid_raw:
                # board_all_stop carries no ids; the fleetState snapshot
                # reconciliation in _ingest_fleet_state handles it.
                return
            sid = _unique_token(sid_raw)
            bus = self._bus(bus_id)
            if status in ("boarded", "waiting", "absent"):
                # Keep the roster cache in sync with direct events too:
                # a student marked absent then waiting again must clear
                # the absent flag, or route start excludes them from
                # EXPECTED and NEVER_BOARDED can never fire for them.
                bus["tracker_status"][sid] = status
                if status == "absent":
                    bus["absent"].add(sid)
                else:
                    bus["absent"].discard(sid)
            if status == "boarded":
                self._board(bus_id, sid)
            elif status == "waiting":
                if bus["students"].get(sid) == "ABSENT" or (
                        bus["active"] and sid not in bus["students"]):
                    # Unknown on an active route: register EXPECTED, or
                    # NEVER_BOARDED can never fire for this student.
                    self._sync_expected(bus_id, sid)
                else:
                    self._alight(bus_id, sid)
            elif status == "absent":
                self._sync_absent(bus_id, sid)
        elif endpoint == "/notifications":
            if str(payload.get("type") or "") == "trip_completed":
                self._end_route(bus_id)

    # -- STATUS polling --------------------------------------------------------
    def poll_once(self) -> None:
        # Drain under the state lock (it mutates bridge state), but run
        # the STATUS round-trip OUTSIDE it: holding the lock across
        # network I/O blocked every tracker read behind a slow monitor.
        # The client's wire lock still serialises batches on the wire.
        with self.lock:
            if self.pending:
                self._drain_pending()
        try:
            blocks = self.client.run(["STATUS"])
        except MonitorUnavailable:
            with self.lock:
                self.connected = False
            return
        with self.lock:
            self._apply_status(blocks)

    def _apply_status(self, blocks) -> None:
        self.connected = True
        lines = blocks[0]
        route_line = next((l for l in lines if l.startswith("ROUTE ")), "")
        count_line = next((l for l in lines if l.startswith("COUNT ")), "")
        students = [l for l in lines if l.startswith("STUDENT ")]
        parts = route_line.split()
        route_id = parts[1] if len(parts) > 1 else "NONE"
        for bus_id, bus in self.buses.items():
            if bus.get("active") and route_id != bus["route_id"]:
                # Monitor route ended / was taken by another bus:
                # clear the stale active flag instead of trusting it.
                bus["active"] = False
                self.log(f"poll reconcile: bus {bus_id} route no longer "
                         f"active on monitor (route={route_id})")
            # The snapshot is the monitor's global state: refresh every
            # bus, or a bus whose route ended / was replaced keeps
            # showing its old route as ACTIVE forever.
            self.last_status[bus_id] = {
                "route": route_line,
                "count": count_line,
                "students": students,
                "raw": lines,
                "updatedAt": time.time(),
            }

    def _poll_loop(self) -> None:
        while True:
            try:
                self.poll_once()
            except Exception as exc:
                self.log(f"poll swallowed error: {exc!r}")
            time.sleep(POLL_SECONDS)

    def start_polling(self) -> None:
        if self._poll_started:
            return
        self._poll_started = True
        thread = threading.Thread(
            target=self._poll_loop, name="qnx-bridge-poll", daemon=True
        )
        thread.start()
        self.log(
            f"bridge polling STATUS every {POLL_SECONDS:g}s via {HOST}:{PORT}"
        )

    # -- read surfaces ---------------------------------------------------------
    def status_payload(self) -> dict:
        with self._try_lock() as acquired:
            if not acquired and self._status_cache is not None:
                return dict(self._status_cache)
            payload = {
                "ok": True,
                "enabled": True,
                "connected": self.connected,
                "monitor": f"{HOST}:{PORT}",
                "routes": {
                    bus_id: {
                        "routeId": bus["route_id"],
                        "active": bus["active"],
                        "students": dict(bus["students"]),
                    }
                    for bus_id, bus in self.buses.items()
                },
                "lastStatus": self.last_status,
                "alertCount": len(self.alerts),
                "recentLog": self.log_lines[-20:],
            }
            self._status_cache = payload
            return payload

    def alerts_payload(self) -> dict:
        # list() copy is safe under the GIL even if a writer appends
        # concurrently; never block a read behind a network batch.
        return {"ok": True, "alerts": list(self.alerts)}

    def merge_alerts_into_fleet(self, fleet: dict) -> dict:
        """Append this bridge's alerts to each bus state's alertFeed.

        Works on the response dict only; stored tracker state is untouched.
        """
        if not self.alerts or not isinstance(fleet, dict):
            return fleet
        # Snapshot alerts first; only the feed merge itself needs the
        # lock, and even that is bounded (see _try_lock).
        alerts_snapshot = list(self.alerts)
        with self._try_lock() as acquired:
            if not acquired:
                return fleet
            for bus_id, entry in fleet.items():
                if not isinstance(entry, dict):
                    continue
                state = entry.get("state")
                if not isinstance(state, dict):
                    continue
                feed = state.get("alertFeed")
                if not isinstance(feed, list):
                    feed = []
                    state["alertFeed"] = feed
                known = {
                    (item.get("text"), item.get("time"))
                    for item in feed
                    if isinstance(item, dict)
                }
                for alert in alerts_snapshot:
                    key = (alert["text"], alert["time"])
                    if alert["busId"] == bus_id and key not in known:
                        feed.append(dict(alert))
                        known.add(key)
        return fleet


# --------------------------------------------------------------------------
# Module singleton used by server.py
# --------------------------------------------------------------------------

BRIDGE = QnxBridge(MonitorClient(HOST, PORT)) if ENABLED else None


def observe_request(path: str, body) -> None:
    if BRIDGE is not None:
        BRIDGE.observe_request(path, body)


def merge_alerts_into_fleet(fleet: dict) -> dict:
    if BRIDGE is None:
        return fleet
    return BRIDGE.merge_alerts_into_fleet(fleet)


def status_payload() -> dict:
    if BRIDGE is None:
        return {"ok": True, "enabled": False}
    return BRIDGE.status_payload()


def alerts_payload() -> dict:
    if BRIDGE is None:
        return {"ok": True, "enabled": False, "alerts": []}
    return BRIDGE.alerts_payload()


if ENABLED and BRIDGE is not None:
    BRIDGE.log(f"bridge enabled -> monitor at {HOST}:{PORT}")
    BRIDGE.start_polling()
