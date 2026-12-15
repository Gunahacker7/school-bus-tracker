# QNX message-passing design (native IPC path)

Status: **design note, not built code.** The shipped monitor
(`monitor/bussafe_monitor.c`) is a POSIX-sockets service so the
off-target School Bus Tracker bridge can reach it over TCP (QEMU
host-forward in the reference setup, in-vehicle LAN in production,
optionally `BUSSAFE_SECRET`-authenticated and/or loopback-bound).
This note is the concrete migration path for on-target QNX clients,
so the "not yet QNX-idiomatic" limitation has a specified fix rather
than a vague intention. Nothing here is claimed as implemented or
tested in QNX.

## Why message passing fits this service

BusSafe is already a single-threaded, serialised command processor:
one command in, one reply block out, no shared-memory state. That is
exactly QNX's native model — a server thread blocked in
`MsgReceive()`, clients blocked in `MsgSend()` until `MsgReply()`.
The state machine, sweep, persistence and validation code would not
change at all; only the transport layer (accept/recv/send) is swapped.

## Mapping

| TCP protocol today | QNX native equivalent |
|---|---|
| `listen()` + `accept()` | `ChannelCreate()` + `ConnectAttach()` / name registration (`name_attach()`) |
| one line per command | one fixed-size message struct per command |
| reply block ending `.` | single `MsgReply()` with a reply struct (alerts inline, count field) |
| `AUTH <secret>` | `MsgSend` credentials: `MsgInfo` scoid/pid checked against an allowlist; no secret on the wire |
| idle/life caps per client | `TimerTimeout()` on `MsgReceive` + pulse for housekeeping |
| SIGTERM stop | pulse code `PULSE_CODE_DISCONNECT` / custom shutdown pulse |
| multi-client `select()` | kernel queues senders on the channel; server replies in arrival order |

## Message definitions (sketch)

```c
/* bussafe_msg.h — shared by monitor and on-target clients */
#define BUSSAFE_MSG_BASE   (_IO_MAX + 1)
#define BUSSAFE_CMD_PING        (BUSSAFE_MSG_BASE + 0)
#define BUSSAFE_CMD_STARTROUTE  (BUSSAFE_MSG_BASE + 1)
#define BUSSAFE_CMD_ADDSTUDENT  (BUSSAFE_MSG_BASE + 2)
#define BUSSAFE_CMD_MARKABSENT  (BUSSAFE_MSG_BASE + 3)
#define BUSSAFE_CMD_BOARD       (BUSSAFE_MSG_BASE + 4)
#define BUSSAFE_CMD_ALIGHT      (BUSSAFE_MSG_BASE + 5)
#define BUSSAFE_CMD_STATUS      (BUSSAFE_MSG_BASE + 6)
#define BUSSAFE_CMD_ENDROUTE    (BUSSAFE_MSG_BASE + 7)

typedef struct {
    uint16_t type;          /* BUSSAFE_CMD_* */
    char     id[48];        /* route/student id, same charset rules */
} bussafe_cmd_t;

typedef struct {
    int32_t  status;        /* 0 ok, else ERR code */
    char     route_id[48];
    uint16_t alert_count;   /* ENDROUTE sweep / replay */
    uint8_t  replay;        /* 1 = idempotent sweep replay */
    struct { char kind[20]; char id[48]; } alerts[512];
} bussafe_reply_t;
```

Server loop (sketch):

```c
chid = ChannelCreate(0);
name_attach(NULL, "bussafe_monitor", 0);
for (;;) {
    rcvid = MsgReceive(chid, &cmd, sizeof(cmd), &info);
    if (rcvid == 0) { /* pulse: shutdown / housekeeping */ continue; }
    if (!sender_allowed(&info)) { MsgError(rcvid, EPERM); continue; }
    handle_command_msg(&cmd, &reply);   /* same core as TCP path */
    MsgReply(rcvid, EOK, &reply, sizeof(reply));
}
```

## Migration steps

1. Split `handle_command()` into a transport-free core
   (`apply_command(cmd, arg) -> reply lines`) — the TCP handler and
   the message handler both call it. (Today the handler writes
   directly to the socket; this is the only refactor needed.)
2. Add `monitor/bussafe_msg_server.c` behind `#ifdef __QNX__`,
   built only by `make qnx`; host build and tests unchanged.
3. On-target clients (HMI, door controller) `name_open("bussafe_monitor")`
   and `MsgSend()`; the tracker bridge keeps TCP + `BUSSAFE_SECRET`
   because it runs off-target.
4. Resource-manager variant: if file-like access is preferred,
   register `/dev/bussafe` with `resmgr_attach()` and map
   `write()` = command, `read()` = STATUS/sweep. Message passing
   first — it matches the request/reply shape with less machinery.
5. Real-time scheduling: run the server thread at a fixed priority
   above the HMI (`pthread_setschedparam`, `SCHED_FIFO`) once the
   message path exists; the sweep is O(roster) with roster ≤ 512,
   so worst-case latency is bounded and measurable on target.

## What stays the same

State machine, atomic persistence, corrupt-state handling, strict
input validation, ENDROUTE idempotent replay, and every test suite —
the protocol suites exercise the TCP transport, and a message-path
suite would reuse the same command scripts against `MsgSend`.
