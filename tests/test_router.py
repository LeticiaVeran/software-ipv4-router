"""
Unit tests of the router. They call the same functions as the main loop, with fake
sockets, so they need neither root nor a network:  python -m unittest discover tests
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "router"))
import router  # noqa: E402

CONFIG = os.path.join(HERE, "..", "config", "r1.conf")
HOST_MAC = bytes.fromhex("020000000a01")
NEIGHBOR_MAC = bytes.fromhex("020000000200")
ip = router.parse_ip


class FakeSocket:
    def __init__(self):
        self.sent = []

    def send(self, frame):
        self.sent.append(frame)


class FakeClock:
    now = 1000.0

    def time(self):
        return self.now


class RouterTest(unittest.TestCase):
    def setUp(self):
        router.config = router.read_config(CONFIG)
        router.arp_cache.clear()
        router.resolutions.clear()
        for name in router.counters:
            router.counters[name] = 0
        self.sockets = {name: FakeSocket() for name in router.config["interfaces"]}
        router.sockets.clear()
        router.sockets.update(self.sockets)
        self.clock = FakeClock()
        real_time = router.time
        router.time = self.clock
        self.addCleanup(setattr, router, "time", real_time)
        self.output = io.StringIO()
        redirect = contextlib.redirect_stdout(self.output)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    # --- helpers ---
    def receive(self, interface, ether_type, payload):
        mac = router.config["interfaces"][interface]["mac"]
        router.handle_frame(interface, mac + HOST_MAC + router.bytes16(ether_type) + payload)

    def arp(self, interface, operation, sender_mac, sender_ip):
        target = router.config["interfaces"][interface]["ip"]
        self.receive(interface, router.TYPE_ARP,
                     router.build_arp(operation, sender_mac, ip(sender_ip), router.MAC_ZERO, target))

    def ping(self, destination, ttl=64, source="10.0.1.10", interface="eth0"):
        packet = bytearray(router.build_ipv4(ip(source), ip(destination), router.PROTO_ICMP,
                                             router.build_icmp(8, 0, b"\x00\x01\x00\x01data")))
        packet[8] = ttl
        packet[10:12] = b"\x00\x00"
        packet[10:12] = router.bytes16(router.checksum(packet[:20]))
        self.receive(interface, router.TYPE_IPV4, bytes(packet))

    def sent(self, interface):
        frames, self.sockets[interface].sent = self.sockets[interface].sent, []
        return frames

    def icmp_type(self, frame):
        self.assertEqual(router.checksum(frame[14:34]), 0)
        return frame[34], frame[35]

    # --- tests ---
    def test_checksum_example_of_rfc_1071(self):
        self.assertEqual(router.checksum(bytes.fromhex("0001f203f4f5f6f7")), 0xFFFF ^ 0xDDF2)

    def test_arp_request_gets_a_reply_padded_to_60_bytes(self):
        self.arp("eth0", 1, HOST_MAC, "10.0.1.10")
        frame, = self.sent("eth0")
        self.assertEqual(len(frame), 60)
        self.assertEqual(frame[0:6], HOST_MAC)
        self.assertEqual(router.read16(frame, 20), 2)

    def test_router_answers_ping(self):
        self.arp("eth0", 2, HOST_MAC, "10.0.1.10")
        self.ping("10.0.1.1")
        frame, = self.sent("eth0")
        self.assertEqual(self.icmp_type(frame), (0, 0))

    def test_forwarding_waits_for_arp_and_decrements_ttl(self):
        self.ping("10.0.4.10", ttl=64)
        request, = self.sent("eth1")
        self.assertEqual(request[0:6], router.MAC_BROADCAST)
        self.arp("eth1", 2, NEIGHBOR_MAC, "10.0.12.2")
        frame, = self.sent("eth1")
        self.assertEqual(frame[0:6], NEIGHBOR_MAC)
        self.assertEqual(frame[22], 63)
        self.assertEqual(router.checksum(frame[14:34]), 0)

    def test_ttl_1_gives_time_exceeded(self):
        self.arp("eth0", 2, HOST_MAC, "10.0.1.10")
        self.ping("10.0.4.10", ttl=1)
        frame, = self.sent("eth0")
        self.assertEqual(self.icmp_type(frame), (11, 0))

    def test_unknown_network_gives_network_unreachable(self):
        self.arp("eth0", 2, HOST_MAC, "10.0.1.10")
        self.ping("8.8.8.8")
        frame, = self.sent("eth0")
        self.assertEqual(self.icmp_type(frame), (3, 0))

    def test_arp_failure_gives_host_unreachable_after_three_requests(self):
        self.arp("eth0", 2, HOST_MAC, "10.0.1.10")
        self.ping("10.0.4.10")
        for _ in range(3):
            self.clock.now += 1.0
            router.check_timers()
        self.assertEqual(len(self.sent("eth1")), 3)
        frame, = self.sent("eth0")
        self.assertEqual(self.icmp_type(frame), (3, 1))

    def test_arp_queue_holds_16_packets(self):
        for _ in range(17):
            self.ping("10.0.4.10")
        self.assertEqual(router.counters["drops_arp_queue"], 1)

    def test_filter_denies_dns_to_the_other_network(self):
        segment = router.build_udp(ip("10.0.1.10"), ip("10.0.4.10"), 4000, 53, b"x")
        packet = router.build_ipv4(ip("10.0.1.10"), ip("10.0.4.10"), router.PROTO_UDP, segment)
        self.receive("eth0", router.TYPE_IPV4, packet)
        self.assertEqual(router.counters["drops_filter"], 1)
        event = json.loads(self.output.getvalue().splitlines()[-1])
        self.assertEqual((event["reason"], event["rule"]), ("filter", 1))

    def test_longest_prefix_wins(self):
        router.config["routes"].append({"network": ip("10.0.4.128"), "prefix": 25,
                                        "via": ip("10.0.1.2"), "interface": "eth0"})
        self.assertEqual(router.choose_route(ip("10.0.4.200"))["interface"], "eth0")
        self.assertEqual(router.choose_route(ip("10.0.4.10"))["interface"], "eth1")

    def test_metrics_over_http(self):
        self.arp("mgmt0", 2, HOST_MAC, "192.168.100.9")
        request = b"GET /metrics HTTP/1.1\r\n\r\n"
        segment = router.build_udp(ip("192.168.100.9"), ip("192.168.100.1"), 5000, 9100, request)
        packet = router.build_ipv4(ip("192.168.100.9"), ip("192.168.100.1"), router.PROTO_UDP, segment)
        self.receive("mgmt0", router.TYPE_IPV4, packet)
        frame, = self.sent("mgmt0")
        self.assertIn(b"200 OK", frame)
        self.assertIn(b"arp_entries 1\n", frame)

    def test_corrupted_header_is_dropped(self):
        packet = bytearray(router.build_ipv4(ip("10.0.1.10"), ip("10.0.4.10"), 1, b"\x08" + bytes(7)))
        packet[8] ^= 1
        self.receive("eth0", router.TYPE_IPV4, bytes(packet))
        self.assertEqual(router.counters["drops_header"], 1)

    def test_invalid_configurations_exit_with_code_1(self):
        base = open(CONFIG, encoding="utf-8").read()
        for bad in ("route 10.0.9.1/24 via 10.0.12.2", "route 10.0.9.0/24 via 10.0.99.1",
                    "filter deny icmp * * 53", "interface eth2 10.0.1.5/25 02:00:00:00:01:05", "foo"):
            with self.subTest(bad), tempfile.TemporaryDirectory() as folder:
                path = os.path.join(folder, "bad.conf")
                with open(path, "w", encoding="utf-8") as f:
                    f.write(base + "\n" + bad + "\n")
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    router.read_config(path)
                self.assertEqual(error.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
