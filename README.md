# Software IPv4 Router

An IPv4 router written in Python with only the standard library. It receives raw Ethernet frames through `AF_PACKET` sockets and builds every ARP, IPv4, ICMP and UDP packet byte by byte, so the Linux kernel does no routing at all.

Final project of the Computer Networks course (DEC7557), UFSC Araranguá, 2026.

## Features

| Layer | What the router does |
|---|---|
| Ethernet | Reads and builds frames, with padding to 60 bytes |
| ARP | Replies, requests with 3 attempts, cache that expires after 30 s, queue of 16 packets per next hop |
| IPv4 | Header and checksum validation, TTL, longest-prefix match, static routes |
| ICMP | Echo reply, time exceeded, network, host and port unreachable |
| Filters | Stateless rules by source, destination, protocol and UDP port |
| Management | JSON logs and metrics in the Prometheus text format, served over HTTP in UDP datagrams on a separate interface |

## Topology of the demo

```
h1 ───── r1 ───── r2 ───── r3 ───── h2
          │        │        │
          └────────┴────────┴─── mgr   (management network)
```

## Run

You need Linux and Python 3. The demo also needs root, `iproute2` and `ping`.

```sh
sudo sh demo.sh
```

The script creates the network with Linux namespaces, starts three routers and shows a ping from `h1` to `h2`, a TTL error, an unreachable network and the metrics of `r1`:

```
64 bytes from 10.0.4.10: icmp_seq=1 ttl=61 time=3.94 ms
From 10.0.1.1 icmp_seq=1 Time to live exceeded
From 10.0.1.1 icmp_seq=1 Destination Net Unreachable
packets_forwarded 8
```

To run one router on your own interfaces: `sudo python3 router/router.py config/r1.conf`

## Test

```sh
python3 -m unittest discover tests
```

The unit tests use fake sockets, so they need neither root nor a network.

## Configuration

```
name r1
interface eth0 10.0.1.1/24 02:00:00:00:01:00
interface eth1 10.0.12.1/24 02:00:00:00:01:01
management mgmt0 192.168.100.1/24 02:00:00:00:01:ff
route 10.0.4.0/24 via 10.0.12.2
filter deny udp 10.0.1.0/24 10.0.4.0/24 53
```

The file is validated before the router starts: repeated names, overlapping networks, host bits in a prefix or an unreachable next hop stop the program with an error message.

## Design choices

- **One thread and one `select`.** The loop wakes up at least every 50 ms to check the ARP timers, so there are no locks around the cache and the queues.
- **ARP cache as a dictionary.** It is read for every forwarded packet, and the lookup takes constant time.
- **One ARP queue per next hop.** A reply releases only its own packets, and a failure drops only them.
- **Routes in a plain list.** With a handful of routes, a trie would add code without a visible gain.

Python handles each packet in user space, so this router is much slower than the Linux kernel. The goal is to show how the protocols work.

## References

- [RFC 826](https://www.rfc-editor.org/rfc/rfc826), ARP
- [RFC 791](https://www.rfc-editor.org/rfc/rfc791), IPv4
- [RFC 792](https://www.rfc-editor.org/rfc/rfc792), ICMP
- [RFC 1071](https://www.rfc-editor.org/rfc/rfc1071), Internet checksum
- [RFC 1812](https://www.rfc-editor.org/rfc/rfc1812), requirements for IPv4 routers

## Authors

Leticia Veran, Valentina Ragnini and Isadora Viana. The course environment and the specification were written by Prof. Frederico Schardong and are not part of this repository. This version was translated to English and has its own demo and tests.
