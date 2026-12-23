#!/bin/sh
# Builds h1 -- r1 -- r2 -- r3 -- h2 with Linux network namespaces, starts one
# router per namespace and checks ping, TTL errors, the filter and the metrics.
# Needs root, iproute2, ping and Python 3. Usage: sudo sh demo.sh
set -e
cd "$(dirname "$0")"
LOGS=$(mktemp -d)
NODES="h1 r1 r2 r3 h2 mgr"

cleanup() {
    kill $PIDS 2>/dev/null || true
    for n in $NODES; do ip netns del "$n" 2>/dev/null || true; done
}
trap cleanup EXIT
PIDS=""

for n in $NODES; do ip netns add "$n"; ip -n "$n" link set lo up; done

# link NODE_A IF_A MAC_A NODE_B IF_B MAC_B
link() {
    ip link add va type veth peer name vb
    ip link set va netns "$1" name "$2" address "$3"
    ip link set vb netns "$4" name "$5" address "$6"
    ip -n "$1" link set "$2" up
    ip -n "$4" link set "$5" up
}
link h1 eth0 02:00:00:00:0a:01 r1 eth0 02:00:00:00:01:00
link r1 eth1 02:00:00:00:01:01 r2 eth0 02:00:00:00:02:00
link r2 eth1 02:00:00:00:02:01 r3 eth0 02:00:00:00:03:00
link r3 eth1 02:00:00:00:03:01 h2 eth0 02:00:00:00:0a:02
for i in 1 2 3; do
    link "r$i" mgmt0 "02:00:00:00:0$i:ff" mgr "m$i" "02:00:00:00:0b:0$i"
done

ip -n h1 addr add 10.0.1.10/24 dev eth0; ip -n h1 route add default via 10.0.1.1
ip -n h2 addr add 10.0.4.10/24 dev eth0; ip -n h2 route add default via 10.0.4.1
ip -n mgr addr add 192.168.100.9/24 dev m1

# The kernel must hand over complete checksums, because the router reads raw frames.
for n in h1 h2; do ip netns exec "$n" ethtool -K eth0 tx off >/dev/null 2>&1 || true; done
ip netns exec mgr ethtool -K m1 tx off >/dev/null 2>&1 || true

for i in 1 2 3; do
    ip netns exec "r$i" python3 router/router.py "config/r$i.conf" >"$LOGS/r$i.log" 2>&1 &
    PIDS="$PIDS $!"
done
sleep 1

echo "== ping h1 -> h2 through three routers"
ip netns exec h1 ping -c 4 -i 0.3 10.0.4.10
echo "== TTL 1: the first router must answer 'Time to live exceeded'"
ip netns exec h1 ping -c 1 -W 2 -t 1 10.0.4.10 || true
echo "== unknown network: 'Destination Net Unreachable'"
ip netns exec h1 ping -c 1 -W 2 8.8.8.8 || true
echo "== metrics of r1"
ip netns exec mgr python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(b"GET /metrics HTTP/1.1\r\n\r\n", ("192.168.100.1", 9100))
text = s.recv(65535).decode()
print("\n".join(l for l in text.splitlines() if l.startswith(("HTTP", "packets", "icmp", "drops_ttl", "drops_no_route"))))
PY
echo "== last log lines of r1"
tail -n 4 "$LOGS/r1.log"
