# BusSafe QNX

**A boarding-safety monitor for school buses, running natively on QNX 8.0.**

Built for the **QNX Global Hackathon 2026** (Automotive & Mobility).

A child who boards a school bus but never gets off is every transport
manager's nightmare — and paper registers, spreadsheets and driver memory
all miss it. BusSafe QNX closes that gap: a small, hardened C service on
QNX 8.0 tracks every student's boarding state during a route, and the
moment a route ends it runs a **safety sweep**:

- `ALERT STILL_ONBOARD <student>` — boarded, but never alighted
- `ALERT NEVER_BOARDED <student>` — expected, but never boarded

Scope is deliberately honest: **boarding safety only**. The system does
not claim drop-off or door-to-door tracking.

## Architecture

```
┌────────────────────────┐   sync batches    ┌──────────────────────┐
│  School Bus Tracker    │ ────────────────▶ │  Tracker backend     │
│  web UI (attendant     │                   │  (Python, SQLite)    │
│  check-in / QR pass)   │ ◀──────────────── │                      │
└────────────────────────┘   alert feed      └──────────┬───────────┘
                                                        │ qnx_bridge.py
                                                        │ (TCP, line protocol)
                                                        ▼
                                             ┌──────────────────────┐
                                             │  bussafe_monitor     │
                                             │  native C service    │
                                             │  on QNX 8.0 (QEMU)   │
                                             │  state file on disk  │
                                             └──────────────────────┘
```

- **`monitor/bussafe_monitor.c`** — the QNX native service (single file,
  ~43 KB of C). Per-student state machine `EXPECTED → ONBOARD → ALIGHTED`
  (plus `ABSENT`, excluded from the NEVER_BOARDED sweep),
  route lifecycle, the end-of-route sweep, and **persistence**: state is
  written atomically (temp file + rename) to `/data/var/bussafe/state`
  on every state-changing event and reloaded at startup, so a crashed or
  killed service recovers the route exactly. A corrupt state file is
  logged and ignored — it can never block startup.
- **`bridge/qnx_bridge.py`** — connects the existing School Bus Tracker
  app to the monitor. It observes the tracker's own sync traffic,
  translates check-in/check-out into `BOARD`/`ALIGHT` commands, starts
  and ends routes, and surfaces sweep alerts back into the tracker's
  alert feed (`GET /api/fleet`) and read endpoints (`GET /api/qnx/alerts`,
  `GET /api/qnx/status`). It is environment-flagged (`BUSSAFE_BRIDGE_ENABLED`,
  **default off**) and failure-isolated: if the monitor is down, the
  tracker behaves exactly as before.
- **`tests/`** — the verification suites described below.

## The monitor protocol

Line-based TCP, guest port **4570** (override: `BUSSAFE_PORT` env or
argv[1]; state path override: `BUSSAFE_STATE` env or argv[2]).
On connect the service sends `BUSSAFE 1.3 READY` (plus `AUTH_REQUIRED`
when a secret is set, see Security). Up to 16 clients may be connected
concurrently; commands execute serially in the monitor's single thread,
so shared route state cannot race, and an idle client cannot lock
others out. Every reply block ends with a line containing only `.`.

| Command | Success reply | Notes |
|---|---|---|
| `AUTH <secret>` | `OK AUTHENTICATED` | required first when `BUSSAFE_SECRET` is set; wrong secret closes the connection |
| `PING` | `OK PONG` | liveness |
| `STARTROUTE <route_id>` | `OK ROUTE_STARTED <id>` | `ERR ROUTE_ACTIVE` if a route is running |
| `ADDSTUDENT <student_id>` | `OK <state> <id>` | roster registration; re-adding reports the actual current state, and re-adding an ABSENT student returns them to EXPECTED |
| `MARKABSENT <student_id>` | `OK ABSENT <id>` | marks a student absent (auto-registers); rejected while ONBOARD/ALIGHTED; absent students raise no NEVER_BOARDED |
| `BOARD <student_id>` | `OK BOARDED <id>` | auto-registers unknown ids (walk-ons); `ERR ALREADY_ONBOARD` on double-board |
| `ALIGHT <student_id>` | `OK ALIGHTED <id>` | `ERR NOT_ONBOARD` / `ERR UNKNOWN_STUDENT` guards |
| `STATUS` | `ROUTE …` + `COUNT …` + one `STUDENT …` line each | full snapshot |
| `ENDROUTE` | `OK ROUTE_ENDED <id>` + `ALERT …` lines + `ALERTS <n>` | runs the safety sweep; **idempotent** — a retry after a lost reply replays the persisted sweep with `REPLAY 1` |
| `QUIT` | `OK BYE` | closes the connection |

A state-changing reply also carries `WARN STATE_NOT_PERSISTED` if the
state-file save failed, so the client never believes an event is
crash-safe when it is not; the bridge surfaces it as an urgent
`STATE_NOT_PERSISTED` alert in the tracker feed. Errors are `ERR <CODE> <message>`. Arity is strict: extra trailing
tokens (e.g. `ENDROUTE later`) are `ERR BADARG`, never silently ignored. Malformed input — empty lines,
garbage, oversized lines, binary bytes — always gets a clean error
reply; the service never crashes or hangs on bad input (proven by the
robustness suite below).

## Build

You need the **QNX Software Development Platform 8.0** (free via the
QNX Everywhere programme) on a Linux host:

```sh
. ~/qnx/sdp800/qnxsdp-env.sh          # your SDP path may differ
qcc -V gcc_ntox86_64 -Wall -Wextra -o bussafe_monitor monitor/bussafe_monitor.c -lsocket
```

(`-lsocket` is required on QNX for the socket API.)
Or use the Makefile: `make qnx` (SDP build) / `make test` (host build + protocol, robustness, bridge-unit and
limitations suites on Linux, no QNX needed).

## Run (QEMU reference setup)

The reference environment is a QNX 8.0 x86-64 target image built with
`mkqnximage`, run under QEMU (TCG is fine; no KVM needed):

```sh
qemu-system-x86_64 -m 512 -smp 1 -cpu max \
  -drive file=disk-qemu.vmdk,if=ide,index=0,format=vmdk -snapshot \
  -netdev user,id=net0,hostfwd=tcp::2222-:22,hostfwd=tcp::14570-:4570 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:d0:2d:5b \
  -display none
```

In the guest (the service runs as an unprivileged user):

```sh
mkdir -p /data/var/bussafe
./bussafe_monitor            # listens on 4570, state in /data/var/bussafe/state
```

Smoke test from the host:

```sh
python3 tests/test_client.py            # 20-check protocol suite
```

## Run the tests

Protocol suites default to the QEMU host-forward (`127.0.0.1:14570` →
guest `:4570`); `make test` runs protocol + robustness against a host
build, plus the bridge-unit and limitations suites. `bridge_test.py` talks to the tracker HTTP API.

| Suite | What it proves | Expected |
|---|---|---|
| `tests/test_client.py` | Full protocol: lifecycle, guards (double-board, alight-without-board, unknown student), absent handling, the alert sweep, cleared STATUS after ENDROUTE | **20/20** |
| `tests/restart_test.py` | Persistence: build a route, snapshot `STATUS`, then restart the monitor (in our runs it was SIGKILLed mid-route) and compare — the recovered `STATUS` must match line for line, and the sweep on the recovered state must be correct | **13/13** (8 + 5) |
| `tests/robust_test.py` | Abuse: empty/whitespace/CRLF lines, garbage commands, missing args, a 5000-char line, binary garbage with NULs, connect/disconnect churn (20 rapid cycles), then a full normal session on the same service life | **25/25** |
| `tests/bridge_test.py` | End-to-end integration: drives the School Bus Tracker through its own HTTP API (check in 2, check out 1, complete the trip) and verifies the monitor-side effects and the alerts in the tracker feed. Needs the tracker running with the bridge enabled | **9/9** |
| `tests/bridge_unit_test.py` | Bridge failure paths with a fake monitor (no tracker/QEMU needed): route loss mid-trip, wrong-route ownership guard, adopt-after-restart roster reconciliation, token edge ids, poll snapshot freshness, alert-feed dedupe, exact reply matching, WARN surfacing, per-bus roster isolation, lost-reply sweep replay capture, non-blocking read surfaces | **34/34** |
| `tests/limitations_test.py` | Shared-secret AUTH (reject-before-auth, wrong-secret close, bridge AUTH), multi-client concurrency (idle client cannot lock others out, shared state), ENDROUTE idempotent replay incl. across monitor restart | **16/16** |

`restart_test.py` expects to control the monitor process for the kill /
restart cycle — see the header comment in the file for its exact usage.

Verified in QNX 8.0 under QEMU (monitor v1.1): **17/17 + 13/13 +
robustness 19/19 + 9/9, bridge-down resilience 5/5**, corrupt-state
recovery. The suites have since grown (protocol **20/20**, robustness
**25/25**, bridge unit **34/34**, limitations **16/16**, monitor v1.3
with ABSENT state, AUTH, multi-client and sweep replay), re-verified
on the host build via `make test` plus a host SIGKILL/restart cycle
(13/13, same C source, `-Wall -Wextra` clean); Grown-suite counts are host-verified;
the v1.1 core counts above are QNX-verified. Both are labelled wherever cited.

## The demo

**Watch the demo video (1:26, public):**
https://www.youtube.com/watch?v=jlcmSMxtBw8
— on the author's tech channel:
https://www.youtube.com/channel/UCyvAavfB1xugxCh0ynjrRrA

The demo video shows a live morning route driven through the real
tracker UI: route start and roster registration in the monitor, two
check-ins, one check-out, the drive to school — and the end-of-route
sweep firing `ALERT STILL_ONBOARD` for the student who never checked
out, visible in both the QNX monitor log and the tracker's alert feed.
Nothing in the demo is mocked; the UI, bridge, monitor and alerts are
the real system running.

![BusSafe QNX demo frame — tracker assumes every boarded child arrived](https://img.youtube.com/vi/jlcmSMxtBw8/maxresdefault.jpg)

## Why QNX, and honest limitations

- **Why QNX:** the monitor is a small native C service for QNX 8.0's
  microkernel environment — deterministic, restartable, and independent
  of the web tracker, so a tracker/browser failure cannot lose the
  boarding state. Atomic state persistence + SIGKILL/restart recovery
  (13/13) is the safety-critical property QNX deployment gives us.
- **Not yet QNX-idiomatic:** it uses POSIX sockets, not QNX message
  passing / resource managers / real-time scheduling yet. The concrete
  migration design (message structs, `MsgReceive` loop, sender
  allowlist instead of a secret, resource-manager variant, RT
  priority) is specified in `docs/QNX-MESSAGE-PASSING.md`; it is a
  design note, not built code, and is not claimed as tested.
- **Known limits:** one active route at a time (one bus per monitor;
  up to 16 concurrent client connections, commands serialised).
  TCP auth is a shared secret when `BUSSAFE_SECRET` is set (see
  Security); without it the protocol is unauthenticated and must stay
  on a trusted LAN / loopback. ENDROUTE is idempotent: a lost sweep
  reply is recovered by retry, which replays the persisted sweep.

## License

MIT — see `LICENSE`. The QNX monitor and bridge are original work for
this hackathon; the School Bus Tracker app they integrate with is the
author's earlier project (also MIT).

## Evidence for judges — what is new, and when

- **New work for QNX Global Hackathon 2026 (Nov 2026):** everything in
  this `bussafe-qnx/` folder — `monitor/bussafe_monitor.c` (native QNX 8.0
  C service), `bridge/qnx_bridge.py`, and all six suites in `tests/`.
  Built and compiled with QNX SDP 8.0 `qcc`; the v1.1 core was
  verified inside QNX 8.0 under QEMU during the hackathon window,
  and the grown v1.3 suites are host-verified (QNX re-run pending,
  see test table above); submitted on Devpost
  23 Nov 2026, editable to 16 Dec 2026 12:30 AM IST.
- **Pre-existing:** the School Bus Tracker web app in the repo root
  (earlier project, MIT) — BusSafe integrates with it, it is not claimed
  as new QNX work.
- **Proof pointers:** test table above (20/20 + 13/13 + 25/25 + 34/34 + 16/16 host / 17/17 + 19/19 QNX v1.1 + 9/9,
  bridge-down 5/5), demo video above, Devpost:
  https://devpost.com/software/bussafe-qnx-school-bus-boarding-safety-on-qnx-8-0

## Security & deployment mitigation

- Monitor TCP protocol (port 4570) supports **shared-secret auth**:
  set `BUSSAFE_SECRET` (8–128 printable non-space chars) on both the
  monitor and the bridge; clients must `AUTH` before any command
  (constant-time compare, wrong secret closes the connection, 10 s
  auth deadline, secret never logged). Without a secret it is
  unauthenticated — reference setup only: trusted in-vehicle LAN or
  QEMU host-forward (`127.0.0.1:14570`), never public; non-QEMU
  deployments can also set `BUSSAFE_BIND=127.0.0.1` for loopback-only.
  TLS is still required before any wider network.
- Bridge is env-flagged (`BUSSAFE_BRIDGE_ENABLED`, default off) and
  failure-isolated; tracker endpoints it uses stay behind the tracker's
  existing staff-token auth.
- Monitor runs unprivileged, state file is atomic temp+rename with
  owner-only permissions (0600, symlink-safe temp creation), corrupt
  state is logged and ignored (never blocks startup), and
  malformed/oversized/binary/control-byte input is rejected without
  executing (robustness suite 25/25 + limitations suite 16/16 host, 19/19 in QNX v1.1). IDs are restricted to a
  log-safe charset, so they cannot inject terminal escapes or forge
  log/state lines.
