# macOS userspace PPPoE bridge
#
# make          - build the bridge (strict warnings, no root needed)
# make test     - build and run the offline engine tests, including a replay of
#                 the captured BRAS trace when a pcap is present (483 checks with
#                 the capture; without any pcap the replay is skipped and prints
#                 "SKIP pcap replay" with 11 fewer checks)
# make check    - strict syntax-only pass
# make check-scripts - syntax-check the packaging entry points
# make clean
#
# Only the live run needs privilege (BPF + pppd).

CC       := clang
CFLAGS   := -std=c11 -Wall -Wextra -Werror -O2 -g
LDFLAGS  :=
TARGET   := pppoe_bridge
TESTS    := test_proto test_mtu_boundary
OBJS     := pppoe_proto.o pppoe_bridge.o
TOBJS    := pppoe_proto.o test_proto.o

.PHONY: all test check check-scripts clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

test_proto: $(TOBJS)
	$(CC) $(CFLAGS) -o $@ $(TOBJS) $(LDFLAGS)

test_mtu_boundary: pppoe_proto.o test_mtu_boundary.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

pppoe_proto.o: pppoe_proto.c pppoe_proto.h
pppoe_bridge.o: pppoe_bridge.c pppoe_proto.h
test_proto.o: test_proto.c pppoe_proto.h
test_mtu_boundary.o: test_mtu_boundary.c pppoe_proto.h

test: $(TESTS)
	./test_proto
	./test_mtu_boundary

check:
	$(CC) $(CFLAGS) -fsyntax-only pppoe_proto.c pppoe_bridge.c test_proto.c test_mtu_boundary.c
	@echo "strict syntax check passed"

check-scripts:
	/bin/bash -n ../packaging/cczu-wired
	/bin/bash -n ../packaging/build-pkg.sh

clean:
	rm -f $(TARGET) $(TESTS) *.o
