# BusSafe QNX — build helpers
# QNX target (needs QNX SDP 8.0 env sourced first):
#   make qnx
# Host smoke build + protocol/robustness suites (Linux, no QNX needed):
#   make test
CC ?= cc
CFLAGS ?= -Wall -Wextra -O2

bussafe_monitor: monitor/bussafe_monitor.c
	$(CC) $(CFLAGS) -o $@ $<

qnx: monitor/bussafe_monitor.c
	qcc -V gcc_ntox86_64 -Wall -Wextra -o bussafe_monitor $< -lsocket

test: bussafe_monitor
	@rm -f /tmp/bussafe-test-state
	@./bussafe_monitor 14571 /tmp/bussafe-test-state & echo $$! > /tmp/bussafe-test.pid; \
	sleep 1; kill -0 $$(cat /tmp/bussafe-test.pid) 2>/dev/null || { echo "monitor failed to start (port busy?)"; exit 1; }; \
	python3 tests/test_client.py 127.0.0.1 14571; rc1=$$?; \
	python3 tests/robust_test.py 127.0.0.1 14571; rc2=$$?; \
	kill $$(cat /tmp/bussafe-test.pid) 2>/dev/null; \
	python3 tests/bridge_unit_test.py; rc3=$$?; \
	python3 tests/limitations_test.py ./bussafe_monitor; rc4=$$?; \
	echo "test_client=$$rc1 robust=$$rc2 bridge_unit=$$rc3 limitations=$$rc4"; \
	test $$rc1 -eq 0 -a $$rc2 -eq 0 -a $$rc3 -eq 0 -a $$rc4 -eq 0

clean:
	rm -f bussafe_monitor

.PHONY: qnx test clean
