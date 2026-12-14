#!/usr/bin/env bash
# Runs sock-core's privileged Linux tests (ARCHITECTURE §15.4) without sudo: the #[ignore] tests
# of the lib (net/ffi/linux_*.rs) and of tests/privileged_capture_linux.rs and
# tests/privileged_raw.rs.
#
# `unshare -rn` starts a shell in a new user namespace, where this user is mapped to root, and
# a new network namespace owned by it. Root there has CAP_NET_RAW and CAP_NET_ADMIN over that
# network namespace only, so the tests can open raw and AF_PACKET sockets, bring lo up and
# create interfaces without touching the host's network or needing sudo. Everything the
# namespace holds (lo, dummy0, sysctls such as ping_group_range) goes away when the shell exits.
#
# Usage: scripts/test-linux-privileged.sh [test-name filter and other libtest arguments]
#
# The tests are built first, outside the namespace, because the namespace has no network; they
# then run with --offline. Each privileged test also checks SOCKWORKER_NETNS=1 and that it is
# not in the initial user namespace, and skips otherwise.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root: the tests change network settings and must run in a" >&2
    echo "namespace of an ordinary user (unshare -rn), never on the host's real network." >&2
    exit 1
fi

if ! unshare -rn true 2>/dev/null; then
    echo "skipped: unprivileged user and network namespaces are not available here (unshare -rn failed)."
    exit 0
fi

if ! command -v ip >/dev/null 2>&1; then
    echo "skipped: the ip command (iproute2) is needed to set up the test namespace."
    exit 0
fi

# Fetch the dependencies (crates.io and git) first: the only network use of this script. The test
# build and the run in the namespace below are offline and need them in $CARGO_HOME.
cargo fetch --locked
cargo test --locked -p sock-core --lib --test privileged_capture_linux --test privileged_raw --no-run

# Inside the namespace. Every network change below affects only the new namespace.
unshare -rn bash -euo pipefail -c '
    ip link set lo up

    # dummy0: a link whose neighbours never answer. Echoes to 198.18.0.2 time out.
    ip link add dummy0 type dummy
    ip addr add 198.18.0.1/24 dev dummy0
    ip link set dummy0 up

    # ---- Capture tests (linux_packet.rs) ----
    # veth0 <-> veth1: a link that behaves like a NIC (pkttypes, promiscuous mode, TX checksum
    # offload). 10.99.0.9 is a permanent neighbour with a foreign MAC on veth1, so datagrams to
    # it leave veth1 (Tx) and arrive at veth0 as PACKET_OTHERHOST (Rx); veth0 has no address.
    ip link add veth0 type veth peer name veth1
    ip addr add 10.99.0.1/24 dev veth1
    ip link set veth0 up
    ip link set veth1 up
    ip neigh add 10.99.0.9 lladdr 02:00:00:00:00:09 dev veth1 nud permanent

    export SOCKWORKER_NETNS=1
    exec cargo test --offline --locked --no-fail-fast -p sock-core --lib \
        --test privileged_capture_linux --test privileged_raw -- --ignored --test-threads=1 "$@"
' test-linux-privileged "$@"
