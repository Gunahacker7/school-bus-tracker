# QNX Evidence — BusSafe QNX

- Monitor: `monitor/bussafe_monitor.c`, native C, QNX SDP 8.0 `qcc -V gcc_ntox86_64 -Wall -Wextra -o bussafe_monitor monitor/bussafe_monitor.c -lsocket`
- Target: QNX 8.0 x86-64 image built with `mkqnximage`, run under QEMU (TCG, no KVM), monitor unprivileged, state `/data/var/bussafe/state`
- Bridge: `bridge/qnx_bridge.py`, POSIX TCP line protocol port 4570, shared-secret AUTH, ABSENT, idempotent ENDROUTE replay
- Tests: protocol 20/20, persistence 13/13, robustness 25/25, bridge e2e 9/9, bridge unit 34/34, limitations 16/16. v1.1 core QNX-verified; grown suites host-verified, labelled as such.
- Native IPC: POSIX sockets today; QNX message-passing migration design in `QNX-MESSAGE-PASSING.md` (design note, not claimed as built).
- Demo: https://www.youtube.com/watch?v=jlcmSMxtBw8 (1:26, public)
