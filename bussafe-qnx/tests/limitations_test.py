#!/usr/bin/env python3
"""Limitations-fixed integration checks: shared-secret AUTH,
multi-client concurrency, ENDROUTE idempotent replay (incl. across a
monitor restart). Spawns its own monitor instances on scratch ports.

Usage: limitations_test.py [path-to-bussafe_monitor]
"""
import os
import socket
import subprocess
import sys
import tempfile
import time

BIN = sys.argv[1] if len(sys.argv) > 1 else "./bussafe_monitor"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bridge"))

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print(f"-- PASS: {name}")
    else:
        failed += 1
        print(f"-- FAIL: {name}")


class Client:
    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.buf = bytearray()
        self.greeting = self._block()

    def _block(self):
        lines = []
        while True:
            while b"\n" not in self.buf:
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise ConnectionError("monitor closed connection")
                self.buf += chunk
            raw, _, rest = bytes(self.buf).partition(b"\n")
            self.buf = bytearray(rest)
            line = raw.rstrip(b"\r").decode()
            if line == ".":
                return lines
            lines.append(line)

    def cmd(self, text):
        self.sock.sendall((text + "\n").encode())
        return self._block()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def start(port, state, secret=None):
    env = dict(os.environ)
    env.pop("BUSSAFE_SECRET", None)
    if secret:
        env["BUSSAFE_SECRET"] = secret
    proc = subprocess.Popen(
        [BIN, str(port), state], env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            c = Client(port)
            return proc, c
        except OSError:
            if proc.poll() is not None:
                raise RuntimeError(f"monitor exited early rc={proc.returncode}")
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("monitor did not start")


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


tmp = tempfile.mkdtemp(prefix="bussafe-limitations-")

# --- multi-client + ENDROUTE replay, incl. across restart -------------
state1 = os.path.join(tmp, "state1")
proc, idle = start(14611, state1)   # idle client holds its connection
try:
    check("greeting v1.3 no auth", idle.greeting == ["BUSSAFE 1.3 READY"])
    other = Client(14611)           # second client while first idles
    check("second client served while first idles",
          other.cmd("PING") == ["OK PONG"])
    check("route start on second client",
          other.cmd("STARTROUTE R9") == ["OK ROUTE_STARTED R9"])
    other.cmd("ADDSTUDENT S1")
    other.cmd("ADDSTUDENT S2")
    other.cmd("BOARD S1")
    status = idle.cmd("STATUS")     # first client sees shared state
    check("idle client sees other client's route",
          "ROUTE R9 ACTIVE" in status and "STUDENT S1 ONBOARD" in status)
    sweep = other.cmd("ENDROUTE")
    check("sweep alerts", "ALERT STILL_ONBOARD S1" in sweep
          and "ALERT NEVER_BOARDED S2" in sweep and "ALERTS 2" in sweep)
    replay = idle.cmd("ENDROUTE")   # retry as if the reply was lost
    check("ENDROUTE retry replays sweep",
          replay == sweep + ["REPLAY 1"])
    other.close()
    idle.close()
finally:
    stop(proc)

proc, c = start(14611, state1)      # restart: replay must persist
try:
    replay = c.cmd("ENDROUTE")
    check("sweep replay survives monitor restart",
          "OK ROUTE_ENDED R9" in replay and "ALERT STILL_ONBOARD S1" in replay
          and "REPLAY 1" in replay)
    c.cmd("STARTROUTE R10")         # new route supersedes old sweep
    c.cmd("ENDROUTE")
    replay = c.cmd("ENDROUTE")
    check("new route replaces replayable sweep",
          "OK ROUTE_ENDED R10" in replay and "ALERTS 0" in replay)
    c.close()
finally:
    stop(proc)

# --- shared-secret AUTH -------------------------------------------------
state2 = os.path.join(tmp, "state2")
proc, c = start(14612, state2, secret="test-secret-123")
try:
    check("greeting demands auth",
          c.greeting == ["BUSSAFE 1.3 READY AUTH_REQUIRED"])
    check("command before AUTH rejected",
          c.cmd("PING")[0].startswith("ERR AUTH_REQUIRED"))
    check("correct AUTH accepted",
          c.cmd("AUTH test-secret-123") == ["OK AUTHENTICATED"])
    check("command after AUTH works", c.cmd("PING") == ["OK PONG"])
    c.close()

    bad = Client(14612)
    reply = bad.cmd("AUTH wrong-secret-999")
    check("wrong AUTH rejected", reply[0].startswith("ERR AUTH_FAILED"))
    try:
        bad.cmd("PING")
        closed = False
    except (ConnectionError, OSError):
        closed = True
    check("wrong AUTH closes connection (one guess)", closed)
    bad.close()

    import qnx_bridge as qb
    good = qb.MonitorClient("127.0.0.1", 14612, secret="test-secret-123")
    check("bridge client AUTHs with secret",
          good.run(["PING"]) == [["OK PONG"]])
    nosecret = qb.MonitorClient("127.0.0.1", 14612, secret="")
    try:
        nosecret.run(["PING"])
        raised = False
    except qb.MonitorUnavailable:
        raised = True
    check("bridge client without secret fails loudly", raised)
finally:
    stop(proc)

print(f"RESULT: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
