#!/usr/bin/env python3
"""Bridge unit checks with a fake monitor client (no tracker/QEMU needed).

Covers failure paths the e2e suite cannot reach: route loss, wrong-route
ownership, adopt-after-restart reconciliation, token edge ids, poll
snapshot freshness, alert-feed dedupe, exact reply matching, WARN
surfacing, and per-bus roster isolation.

Run: python3 tests/bridge_unit_test.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bridge"))
import qnx_bridge as qb  # noqa: E402

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print(f"-- PASS: {name}")
    else:
        failed += 1
        print(f"-- FAIL: {name}")


class Fake:
    def __init__(self, script):
        self.script = script
        self.calls = []

    def run(self, cmds):
        self.calls.append(list(cmds))
        return self.script(cmds)


# Token edge ids: "." / ".." are reserved by the monitor.
check("token '.' hashed, not literal", qb._token(".") not in (".", ".."))
check("token '..' hashed, not literal", qb._token("..") not in (".", ".."))
check("token '.' != token '..'", qb._token(".") != qb._token(".."))
check("normal token unchanged", qb._token("STU001") == "STU001")

# ALIGHT after monitor route loss must recreate the route, not requeue forever.
state = {"route": None}


def alight_script(cmds):
    out = []
    for cmd in cmds:
        if cmd == "STATUS":
            out.append([f"ROUTE {state['route']} ACTIVE"] if state["route"]
                       else ["ROUTE NONE INACTIVE"])
        elif cmd.startswith("STARTROUTE"):
            state["route"] = cmd.split()[1]
            out.append([f"OK ROUTE_STARTED {state['route']}"])
        elif cmd.startswith("ADDSTUDENT"):
            out.append([f"OK EXPECTED {cmd.split()[1]}"])
        elif cmd.startswith("ALIGHT"):
            out.append([f"ERR NOT_ONBOARD {cmd.split()[1]}"]
                       if state["route"] else ["ERR NO_ROUTE no active route"])
        else:
            out.append(["OK PONG"])
    return out


b = qb.QnxBridge(Fake(alight_script))
bus = b._bus("12")
bus["active"] = True
bus["students"] = {"S1": "ONBOARD"}
bus["tracker_status"] = {"S1": "waiting"}
b._alight("12", "S1")
check("alight after route loss completes (no pending)", b.pending == [])
check("alight after route loss marks ALIGHTED",
      bus["students"].get("S1") == "ALIGHTED")

# ENDROUTE must never end another bus's route, nor alert-loop on retry.
def end_script(cmds):
    return [["ROUTE RTE-99 ACTIVE"]] if cmds == ["STATUS"] else [["OK PONG"]]


b2 = qb.QnxBridge(Fake(end_script))
bus2 = b2._bus("12")
bus2["active"] = True
bus2["students"] = {"S1": "ONBOARD"}
b2._end_route("12")
check("wrong-route ENDROUTE not sent",
      all(c != ["ENDROUTE"] for c in b2.client.calls))
check("wrong-route sweep-failed alerted once",
      [a["kind"] for a in b2.alerts] == ["SWEEP_FAILED"])
check("wrong-route end not requeued", b2.pending == [])

# Adopt-after-restart reconciles absent/boarded roster states.
def adopt_script(cmds):
    if cmds[0].startswith("STARTROUTE"):
        return [["ERR ROUTE_ACTIVE a route is already active"]] + \
               [["ERR NO_ROUTE x"]] * (len(cmds) - 1)
    if cmds == ["STATUS"]:
        return [["ROUTE RTE-12 ACTIVE", "STUDENT S1 EXPECTED",
                 "STUDENT S2 EXPECTED"]]
    out = []
    for cmd in cmds:
        if cmd.startswith("MARKABSENT"):
            out.append([f"OK ABSENT {cmd.split()[1]}"])
        elif cmd.startswith("BOARD"):
            out.append([f"OK BOARDED {cmd.split()[1]}"])
        else:
            out.append(["OK PONG"])
    return out


b3 = qb.QnxBridge(Fake(adopt_script))
bus3 = b3._bus("12")
bus3["tracker_status"] = {"S1": "boarded", "S2": "absent"}
bus3["absent"] = {"S2"}
check("adopt succeeds", b3._ensure_route("12") is True)
check("adopted boarded student BOARDed", bus3["students"].get("S1") == "ONBOARD")
check("adopted absent student ABSENT (no false NEVER_BOARDED)",
      bus3["students"].get("S2") == "ABSENT")

# Poll snapshot refreshes every bus, not only the route owner.
b4 = qb.QnxBridge(Fake(lambda cmds: [["ROUTE RTE-99 ACTIVE", "COUNT TOTAL 0"]]))
b4._bus("12")
b4.last_status["12"] = {"route": "ROUTE RTE-12 ACTIVE"}
b4.poll_once()
check("poll snapshot not stale for non-owner bus",
      b4.last_status["12"]["route"] == "ROUTE RTE-99 ACTIVE")

# Alert-feed merge dedupes identical alerts within one merge.
b5 = qb.QnxBridge(Fake(lambda cmds: [["OK PONG"]]))
b5._bus("12")
alert = {"time": "1:00 PM", "type": "urgent", "text": "same", "school": "",
         "pinned": True, "source": "qnx-bussafe", "busId": "12",
         "studentId": "S1", "kind": "STILL_ONBOARD"}
b5.alerts = [dict(alert), dict(alert)]
fleet = {"12": {"state": {"alertFeed": []}}}
b5.merge_alerts_into_fleet(fleet)
check("merge dedupes identical alerts",
      len(fleet["12"]["state"]["alertFeed"]) == 1)

# Prefix reply for another student (S10) must not mark S1 onboard, and
# WARN STATE_NOT_PERSISTED must surface as an alert, not silent success.
class PrefixFake:
    def run(self, cmds):
        return [["ROUTE RTE-12 ACTIVE"]] if cmds == ["STATUS"] else [["OK BOARDED S10"]]


b6 = qb.QnxBridge(PrefixFake())
bus6 = b6._bus("12"); bus6["active"] = True; bus6["students"] = {"S1": "EXPECTED"}
b6._board("12", "S1")
check("prefix reply S10 does not board S1", bus6["students"].get("S1") == "EXPECTED")


class WarnFake:
    def run(self, cmds):
        return [["ROUTE RTE-12 ACTIVE"]] if cmds == ["STATUS"] else \
            [["OK BOARDED S1", "WARN STATE_NOT_PERSISTED"]]


b7 = qb.QnxBridge(WarnFake())
bus7 = b7._bus("12"); bus7["active"] = True; bus7["students"] = {"S1": "EXPECTED"}
b7._board("12", "S1")
check("WARN STATE_NOT_PERSISTED alerts", [a["kind"] for a in b7.alerts] == ["STATE_NOT_PERSISTED"])

# Per-bus payload missing this bus must not ingest another bus's stops.
b8 = qb.QnxBridge(Fake(lambda cmds: [["OK PONG"]]))
b8._ingest_fleet_state("12", {"fleetStateByBus": {"99": {"busStops": []}},
                              "busStops": [{"roster": [{"id": "X1", "status": "waiting"}]}]})
check("missing-bus payload does not ingest top-level roster",
      b8._bus("12")["tracker_status"] == {})

# ENDROUTE reply lost: monitor inactive, retry replays persisted sweep
# and the bridge captures those alerts instead of SWEEP_FAILED.
def replay_script(cmds):
    if cmds == ["STATUS"]:
        return [["ROUTE NONE INACTIVE"]]
    if cmds == ["ENDROUTE"]:
        return [["OK ROUTE_ENDED RTE-12", "ALERT STILL_ONBOARD S1",
                 "ALERTS 1", "REPLAY 1"]]
    return [["OK PONG"]]


b9 = qb.QnxBridge(Fake(replay_script))
bus9 = b9._bus("12")
bus9["active"] = True
bus9["students"] = {"S1": "ONBOARD"}
b9._end_route("12")
check("lost-reply ENDROUTE replay captures sweep alert",
      [a["kind"] for a in b9.alerts] == ["STILL_ONBOARD"])
check("replay clears active/students, no requeue",
      bus9["active"] is False and bus9["students"] == {} and b9.pending == [])

# Read surfaces must not block behind a writer holding the state lock
# across a network batch.
import threading  # noqa: E402
import time  # noqa: E402

b10 = qb.QnxBridge(Fake(lambda cmds: [["OK PONG"]]))
b10._bus("12")
b10.status_payload()  # seed cache
b10.lock.acquire()
try:
    t0 = time.monotonic()
    payload = b10.status_payload()
    elapsed = time.monotonic() - t0
    alerts = b10.alerts_payload()
finally:
    b10.lock.release()
check("status read bounded while writer holds lock", elapsed < 1.0 and payload["ok"])
check("alerts read does not block on writer lock", alerts["ok"] is True)


# Fresh route restart restores boarded/alighted state (not EXPECTED reset).
def fresh_script(cmds):
    out = []
    for cmd in cmds:
        verb, _, arg = cmd.partition(" ")
        if verb == "STARTROUTE":
            out.append([f"OK ROUTE_STARTED {arg}"])
        elif verb == "ADDSTUDENT":
            out.append([f"OK EXPECTED {arg}"])
        elif verb == "BOARD":
            out.append([f"OK BOARDED {arg}"])
        elif verb == "ALIGHT":
            out.append([f"OK ALIGHTED {arg}"])
        elif verb == "MARKABSENT":
            out.append([f"OK ABSENT {arg}"])
        else:
            out.append(["OK PONG"])
    return out


b11 = qb.QnxBridge(Fake(fresh_script))
bus11 = b11._bus("12")
bus11["tracker_status"] = {"S1": "boarded", "S2": "waiting", "S3": "absent"}
bus11["students"] = {"S2": "ALIGHTED"}   # prior route state
bus11["absent"] = {"S3"}
check("fresh restart succeeds", b11._ensure_route("12") is True)
check("fresh restart re-BOARDs boarded", bus11["students"].get("S1") == "ONBOARD")
check("fresh restart restores ALIGHTED", bus11["students"].get("S2") == "ALIGHTED")
check("fresh restart keeps ABSENT", bus11["students"].get("S3") == "ABSENT")

# Late roster registration must not ADDSTUDENT onto another bus's route.
b12 = qb.QnxBridge(Fake(lambda cmds: [["ROUTE RTE-99 ACTIVE"]]
                        if cmds == ["STATUS"] else [["OK EXPECTED X1"]]))
bus12 = b12._bus("12"); bus12["active"] = True
b12._ingest_fleet_state("12", {"busStops": [{"roster": [
    {"id": "X1", "status": "waiting"}]}]})
check("late roster not added to wrong route",
      all(not c[0].startswith("ADDSTUDENT") for c in b12.client.calls)
      and bus12["active"] is False)

# No-show trip: nobody boarded, trip_completed still sweeps NEVER_BOARDED.
def noshow_script(cmds):
    out = []
    for cmd in cmds:
        verb, _, arg = cmd.partition(" ")
        if verb == "STARTROUTE":
            out.append([f"OK ROUTE_STARTED {arg}"])
        elif verb == "ADDSTUDENT":
            out.append([f"OK EXPECTED {arg}"])
        elif verb == "STATUS":
            out.append(["ROUTE RTE-12 ACTIVE"])
        elif verb == "ENDROUTE":
            out.append(["OK ROUTE_ENDED RTE-12",
                        "ALERT NEVER_BOARDED S1", "ALERTS 1"])
        else:
            out.append(["OK PONG"])
    return out


b13 = qb.QnxBridge(Fake(noshow_script))
bus13 = b13._bus("12")
bus13["tracker_status"] = {"S1": "waiting"}
b13._end_route("12")
check("no-show trip sweeps NEVER_BOARDED",
      [a["kind"] for a in b13.alerts] == ["NEVER_BOARDED"])
b13._end_route("12")   # duplicate trip_completed must not re-sweep
check("duplicate trip_completed does not re-sweep", len(b13.alerts) == 1)

# Line-audit fixes: per-event isolation, alert dedupe, WARN once/route,
# pending expiry, secret validation, poll reconcile.
b14 = qb.QnxBridge(Fake(fresh_script))
b14.observe_request("/api/sync", {"activeBusId": "12", "events": [
    {"endpoint": "/attendance", "busId": "x" * 65,
     "payload": {"studentId": "S1", "status": "boarded"}},
    {"endpoint": "/attendance", "busId": "12",
     "payload": {"studentId": "S1", "status": "boarded"}},
]})
check("one bad event does not kill batch",
      b14._bus("12")["students"].get("S1") == "ONBOARD")

b15 = qb.QnxBridge(Fake(lambda cmds: [["OK PONG"]]))
b15._record_alert("12", "STILL_ONBOARD", "S1")
b15._record_alert("12", "STILL_ONBOARD", "S1")
check("alert dedupe at record", len(b15.alerts) == 1)
b15._note_warn("12", [["WARN STATE_NOT_PERSISTED"]])
b15._note_warn("12", [["WARN STATE_NOT_PERSISTED"]])
check("WARN alert once per route",
      [a["kind"] for a in b15.alerts].count("STATE_NOT_PERSISTED") == 1)

b16 = qb.QnxBridge(Fake(lambda cmds: [["OK PONG"]]))
b16._queue("board", "12", "S1")
b16._queue("end", "12")
old = time.monotonic() - qb.PENDING_TTL_SECONDS - 1
b16.pending = [(op, b_, s, old) for op, b_, s, _t in b16.pending]
b16._prune_pending()
check("stale pending expires, ENDROUTE exempt",
      [op for op, _b, _s, _t in b16.pending] == ["end"])

check("secret with space/newline rejected",
      not qb._valid_secret("bad secret1")
      and not qb._valid_secret("bad\nsecret1")
      and qb._valid_secret("good-secret-1"))

b17 = qb.QnxBridge(Fake(lambda cmds: [["ROUTE RTE-99 ACTIVE",
                                       "COUNT TOTAL 0"]]))
bus17 = b17._bus("12"); bus17["active"] = True
b17.poll_once()
check("poll reconcile clears stale active", bus17["active"] is False)


print(f"RESULT: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
