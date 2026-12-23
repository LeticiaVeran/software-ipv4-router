#!/usr/bin/env python3
"""
IPv4 router in software, written in Python with the standard library only.

Usage:  ./router.py CONFIG_FILE

The program opens one raw socket (AF_PACKET) per interface. Each socket receives
whole Ethernet frames as bytes, and the program builds and sends its own frames
byte by byte.

The file follows the path of a frame through the router:

   1. Constants and router state (counters, ARP cache, queues)
   2. Small helpers: bytes <-> numbers, addresses, checksum
   3. Logs (JSON lines on standard output) and drops
   4. Configuration file: parsing and validation
   5. Ethernet: receiving and sending frames
   6. ARP: replies, requests, cache, queue and timers
   7. IPv4: validation, processing order, routes, filters and TTL
   8. ICMP: echo replies and error messages
   9. Local delivery: UDP and the HTTP metrics server
  10. Main loop
"""

import json
import select
import signal
import socket
import sys
import time
import traceback


# ============================================================================
# 1. CONSTANTS AND ROUTER STATE
# ============================================================================

ETH_P_ALL = 0x0003          # "all protocols": receives every frame
PACKET_OUTGOING = 4         # mark of the frames sent by this program

TYPE_IPV4 = 0x0800          # EtherType of IPv4
TYPE_ARP = 0x0806           # EtherType of ARP

MAC_BROADCAST = b"\xff\xff\xff\xff\xff\xff"
MAC_ZERO = b"\x00\x00\x00\x00\x00\x00"

PROTO_ICMP = 1
PROTO_UDP = 17
METRICS_PORT = 9100

ARP_ENTRY_LIFETIME = 30.0   # an ARP cache entry is valid for 30 s
ARP_QUEUE_SIZE = 16         # at most 16 packets waiting for each next hop
INITIAL_TTL = 64            # TTL of the packets created by the router
SELECT_TIMEOUT = 0.05       # how often the ARP timers are checked

# Configuration read from the file (filled in by read_config).
config = None

# Open sockets: interface name -> socket.
sockets = {}

# ARP cache: ip (number) -> {"mac": bytes, "interface": name, "expires": time}
arp_cache = {}

# ARP resolutions in progress. Key: ip of the next hop. Value:
#   {"interface": where the requests are sent,
#    "started":   time of the first request,
#    "requests":  how many requests were sent (1, 2 or 3),
#    "queue":     packets waiting for the reply, in order of arrival}
resolutions = {}

# Metric names, in the order in which they are reported.
METRIC_ORDER = [
    "frames_received_eth0", "frames_sent_eth0",
    "frames_received_eth1", "frames_sent_eth1",
    "frames_received_mgmt0", "frames_sent_mgmt0",
    "packets_forwarded", "icmp_generated", "http_responses",
    "arp_entries", "arp_pending",
    "drops_frame", "drops_header", "drops_ttl",
    "drops_no_route", "drops_arp", "drops_arp_queue",
    "drops_filter", "drops_local",
]

# Counters: they all start at zero.
counters = {}
for metric_name in METRIC_ORDER:
    counters[metric_name] = 0


# ============================================================================
# 2. SMALL HELPERS: BYTES, ADDRESSES AND CHECKSUM
# ============================================================================
# IP addresses are kept as 32-bit integers, so checking whether an address
# belongs to a network is a single operation with the mask:
#     (ip & mask) == network

def read16(data, position):
    """Reads 2 bytes in network order (most significant first)."""
    return data[position] * 256 + data[position + 1]


def bytes16(number):
    """Turns a number from 0 to 65535 into 2 bytes, in network order."""
    return bytes([number // 256, number % 256])


def ip_from_bytes(four_bytes):
    """4 bytes -> 32-bit number."""
    return int.from_bytes(four_bytes, "big")


def ip_to_bytes(ip):
    """32-bit number -> 4 bytes."""
    return ip.to_bytes(4, "big")


def ip_to_text(ip):
    """32-bit number -> text such as '10.0.1.1'."""
    b = ip_to_bytes(ip)
    return str(b[0]) + "." + str(b[1]) + "." + str(b[2]) + "." + str(b[3])


def mac_to_text(mac):
    """6 bytes -> text such as '02:00:00:00:01:00'."""
    parts = []
    for byte in mac:
        parts.append(format(byte, "02x"))
    return ":".join(parts)


def netmask(prefix):
    """Prefix /24 -> mask 255.255.255.0 (as a number)."""
    if prefix == 0:
        return 0
    return (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF


def in_network(ip, network, prefix):
    """Does the address belong to network/prefix?"""
    return (ip & netmask(prefix)) == network


def broadcast_of(network, prefix):
    """Last address of the network (all host bits set to 1)."""
    return network | (0xFFFFFFFF ^ netmask(prefix))


def checksum(data):
    """
    Internet checksum (RFC 1071), used by IPv4, ICMP and UDP: one's complement
    sum of the 16-bit words, inverted.
    To CHECK a message, compute it over the data with the received checksum
    inside: the result is 0 when the checksum is right.
    """
    if len(data) % 2 == 1:
        data = data + b"\x00"            # odd size: one zero byte, only for the sum
    total = 0
    for i in range(0, len(data), 2):
        total = total + data[i] * 256 + data[i + 1]
    while total > 0xFFFF:                # wrap around what does not fit in 16 bits
        total = (total & 0xFFFF) + (total >> 16)
    return 0xFFFF ^ total                # one's complement


# ============================================================================
# 3. LOGS AND DROPS
# ============================================================================

def log(event, **fields):
    """
    Writes an event as one JSON line on standard output.
    Field t always has three decimal places; the others keep the given order.
    """
    line = '{"t": ' + format(time.time(), ".3f") + ', "event": "' + event + '"'
    for name, value in fields.items():
        line = line + ', "' + name + '": ' + json.dumps(value)
    line = line + "}"
    print(line, flush=True)


def drop(reason, packet=None, rule=None):
    """
    Drops a frame or packet: adds 1 to drops_REASON and, except for 'frame' and
    'header', logs the source, the destination and the protocol.
    'packet' holds the bytes of the IPv4 packet.
    """
    counters["drops_" + reason] += 1
    if reason == "frame" or reason == "header":
        return
    source = ip_to_text(ip_from_bytes(packet[12:16]))
    destination = ip_to_text(ip_from_bytes(packet[16:20]))
    protocol = packet[9]
    if rule is None:
        log("drop", reason=reason, source=source, destination=destination, protocol=protocol)
    else:
        log("drop", reason=reason, source=source, destination=destination, protocol=protocol, rule=rule)


def debug(message):
    """Debug messages go to standard error, never to standard output."""
    print(message, file=sys.stderr, flush=True)


# ============================================================================
# 4. CONFIGURATION FILE
# ============================================================================

def config_error(message):
    """Invalid file: the reason goes to standard error and the exit code is 1."""
    print("invalid configuration: " + message, file=sys.stderr, flush=True)
    sys.exit(1)


def only_digits(text):
    """True if the text is not empty and only has the digits 0 to 9."""
    if text == "":
        return False
    for character in text:
        if character not in "0123456789":
            return False
    return True


def parse_ip(text):
    """'10.0.1.1' -> number. Returns None if the text is not a valid address."""
    parts = text.split(".")
    if len(parts) != 4:
        return None
    number = 0
    for part in parts:
        if not only_digits(part) or len(part) > 3:
            return None
        value = int(part)
        if value > 255:
            return None
        number = number * 256 + value
    return number


def parse_prefix(text):
    """'10.0.1.0/24' -> (address, 24). Returns None if it is not valid."""
    parts = text.split("/")
    if len(parts) != 2:
        return None
    ip = parse_ip(parts[0])
    if ip is None:
        return None
    if not only_digits(parts[1]) or len(parts[1]) > 2:
        return None
    prefix = int(parts[1])
    if prefix > 32:
        return None
    return (ip, prefix)


def parse_mac(text):
    """'02:00:00:00:01:00' -> 6 bytes. Only accepts lowercase letters."""
    parts = text.split(":")
    if len(parts) != 6:
        return None
    result = b""
    for part in parts:
        if len(part) != 2:
            return None
        for character in part:
            if character not in "0123456789abcdef":
                return None
        result = result + bytes([int(part, 16)])
    return result


def parse_filter_network(text, line):
    """Source or destination of a filter: '*' (any) or a prefix without host bits."""
    if text == "*":
        return None
    parsed = parse_prefix(text)
    if parsed is None:
        config_error(f"line {line}: invalid prefix {text!r}")
    ip, prefix = parsed
    if ip & netmask(prefix) != ip:
        config_error(f"line {line}: prefix {text} has host bits set")
    return (ip, prefix)


def read_config(path):
    """Reads and validates the file. Exits with code 1 if anything is wrong."""
    try:
        file = open(path, encoding="utf-8")
        lines = file.read().splitlines()
        file.close()
    except (OSError, UnicodeDecodeError) as error:
        config_error(f"could not read {path}: {error}")

    names = []
    interfaces = []      # dictionaries: name, ip, prefix, network, broadcast, mac, management
    parsed_routes = []   # (network, prefix, via, line number)
    filters = []

    line_number = 0
    for line in lines:
        line_number = line_number + 1
        fields = line.split()                  # split on one or more spaces
        if len(fields) == 0:                   # empty line
            continue
        if fields[0].startswith("#"):          # comment
            continue
        directive = fields[0]

        if directive == "name":
            if len(fields) != 2:
                config_error(f"line {line_number}: 'name' needs 1 field")
            names.append(fields[1])

        elif directive == "interface" or directive == "management":
            if len(fields) != 4:
                config_error(f"line {line_number}: '{directive}' needs 3 fields")
            address = parse_prefix(fields[2])
            if address is None:
                config_error(f"line {line_number}: invalid address {fields[2]!r}")
            mac = parse_mac(fields[3])
            if mac is None:
                config_error(f"line {line_number}: invalid MAC address {fields[3]!r}")
            ip, prefix = address
            network = ip & netmask(prefix)
            broadcast = broadcast_of(network, prefix)
            if ip == network or ip == broadcast:
                config_error(f"line {line_number}: {fields[2]} is the network or broadcast address")
            interfaces.append({
                "name": fields[1], "ip": ip, "prefix": prefix, "network": network,
                "broadcast": broadcast, "mac": mac, "management": directive == "management",
            })

        elif directive == "route":
            if len(fields) != 4 or fields[2] != "via":
                config_error(f"line {line_number}: use 'route PREFIX via ADDRESS'")
            destination = parse_prefix(fields[1])
            if destination is None:
                config_error(f"line {line_number}: invalid prefix {fields[1]!r}")
            via = parse_ip(fields[3])
            if via is None:
                config_error(f"line {line_number}: invalid next hop {fields[3]!r}")
            network, prefix = destination
            if network & netmask(prefix) != network:
                config_error(f"line {line_number}: prefix {fields[1]} has host bits set")
            parsed_routes.append((network, prefix, via, line_number))

        elif directive == "filter":
            if len(fields) != 6:
                config_error(f"line {line_number}: 'filter' needs 5 fields")
            action = fields[1]
            protocol = fields[2]
            if action != "allow" and action != "deny":
                config_error(f"line {line_number}: invalid action {action!r}")
            if protocol not in ("icmp", "udp", "*"):
                config_error(f"line {line_number}: invalid protocol {protocol!r}")
            source = parse_filter_network(fields[3], line_number)
            destination = parse_filter_network(fields[4], line_number)
            if fields[5] == "*":
                port = None
            else:
                if not only_digits(fields[5]) or len(fields[5]) > 5:
                    config_error(f"line {line_number}: invalid port {fields[5]!r}")
                port = int(fields[5])
                if port < 1 or port > 65535:
                    config_error(f"line {line_number}: port out of the range 1 to 65535")
                if protocol != "udp":
                    config_error(f"line {line_number}: a port number needs protocol udp")
            filters.append({
                "number": len(filters) + 1, "action": action, "protocol": protocol,
                "source": source, "destination": destination, "port": port,
            })

        else:
            config_error(f"line {line_number}: unknown directive {directive!r}")

    # --- Checks that depend on the whole file ---
    if len(names) != 1:
        config_error("exactly one 'name' line is required")

    management = []
    data = []
    for interface in interfaces:
        if interface["management"]:
            management.append(interface)
        else:
            data.append(interface)
    if len(management) != 1:
        config_error("exactly one 'management' line is required")
    if len(data) == 0:
        config_error("at least one 'interface' line is required")

    # Two interfaces (management included) cannot share a name or a MAC address,
    # and their networks cannot overlap.
    for i in range(len(interfaces)):
        for j in range(i + 1, len(interfaces)):
            a = interfaces[i]
            b = interfaces[j]
            if a["name"] == b["name"]:
                config_error(f"two interfaces are named {a['name']}")
            if a["mac"] == b["mac"]:
                config_error(f"{a['name']} and {b['name']} have the same MAC address")
            shorter = min(a["prefix"], b["prefix"])
            if (a["network"] & netmask(shorter)) == (b["network"] & netmask(shorter)):
                config_error(f"the networks of {a['name']} and {b['name']} overlap")

    router_addresses = []
    for interface in interfaces:
        router_addresses.append(interface["ip"])

    # Routing table: connected networks first (via = None), then static routes.
    # A route is only replaced by a LONGER prefix, so in a tie the first one
    # wins: the connected network.
    routes = []
    for interface in data:
        routes.append({"network": interface["network"], "prefix": interface["prefix"],
                       "via": None, "interface": interface["name"]})

    seen_prefixes = []
    for network, prefix, via, line_number in parsed_routes:
        if (network, prefix) in seen_prefixes:
            config_error(f"line {line_number}: repeated route for the same prefix")
        seen_prefixes.append((network, prefix))
        if via in router_addresses:
            config_error(f"line {line_number}: the next hop is an address of this router")
        output = None
        for interface in data:                  # the management network does not count
            if in_network(via, interface["network"], interface["prefix"]):
                output = interface["name"]
        if output is None:
            config_error(f"line {line_number}: the next hop is not in a data network")
        routes.append({"network": network, "prefix": prefix, "via": via, "interface": output})

    interfaces_by_name = {}
    for interface in interfaces:
        interfaces_by_name[interface["name"]] = interface

    return {
        "name": names[0],
        "interfaces": interfaces_by_name,
        "management": management[0]["name"],
        "addresses": router_addresses,
        "routes": routes,
        "filters": filters,
    }


# ============================================================================
# 5. ETHERNET
# ============================================================================

def handle_frame(interface, frame):
    """First step of every received frame."""
    counters["frames_received_" + interface] += 1

    if len(frame) < 14:
        drop("frame")
        return

    destination_mac = frame[0:6]
    my_mac = config["interfaces"][interface]["mac"]
    if destination_mac != my_mac and destination_mac != MAC_BROADCAST:
        drop("frame")                           # not for us
        return

    ether_type = read16(frame, 12)
    payload = frame[14:]
    if ether_type == TYPE_IPV4:
        handle_ipv4(interface, payload, destination_mac == MAC_BROADCAST)
    elif ether_type == TYPE_ARP:
        handle_arp(interface, payload)
    else:
        drop("frame")                           # IPv6, VLAN and others are not handled


def send_frame(interface, destination_mac, ether_type, payload):
    """Builds the Ethernet header, pads the frame to 60 bytes and sends it."""
    source_mac = config["interfaces"][interface]["mac"]
    frame = destination_mac + source_mac + bytes16(ether_type) + payload
    if len(frame) < 60:
        frame = frame + bytes(60 - len(frame))  # zero padding
    try:
        sockets[interface].send(frame)
    except OSError as error:
        debug(f"could not send on {interface}: {error}")
        return
    counters["frames_sent_" + interface] += 1


# ============================================================================
# 6. ARP
# ============================================================================

def build_arp(operation, sender_mac, sender_ip, target_mac, target_ip):
    """28-byte ARP message for Ethernet (hardware type 1) and IPv4 (0x0800)."""
    return (bytes16(1) + bytes16(TYPE_IPV4) + bytes([6, 4]) + bytes16(operation) +
            sender_mac + ip_to_bytes(sender_ip) +
            target_mac + ip_to_bytes(target_ip))


def handle_arp(interface, payload):
    """Received ARP message: validates, learns and, if it is a request, replies."""
    if len(payload) < 28:
        drop("frame")
        return
    if read16(payload, 0) != 1 or read16(payload, 2) != TYPE_IPV4 or payload[4] != 6 or payload[5] != 4:
        drop("frame")
        return
    operation = read16(payload, 6)
    if operation != 1 and operation != 2:
        drop("frame")
        return

    sender_mac = payload[8:14]
    sender_ip = ip_from_bytes(payload[14:18])
    target_ip = ip_from_bytes(payload[24:28])
    mine = config["interfaces"][interface]

    # Not for the address of this interface, or sent by 0.0.0.0: ignored
    # (it is not a drop; it only counts in frames_received).
    if target_ip != mine["ip"] or sender_ip == 0:
        return

    learn_arp(sender_ip, sender_mac, interface)

    if operation == 1:
        # Unicast reply to the MAC address found INSIDE the ARP message.
        reply = build_arp(2, mine["mac"], mine["ip"], sender_mac, sender_ip)
        send_frame(interface, sender_mac, TYPE_ARP, reply)


def learn_arp(ip, mac, interface):
    """Creates or updates the cache entry and releases its queue, if any."""
    log("arp_learned", ip=ip_to_text(ip), mac=mac_to_text(mac), interface=interface)
    arp_cache[ip] = {"mac": mac, "interface": interface, "expires": time.time() + ARP_ENTRY_LIFETIME}

    if ip in resolutions:
        resolution = resolutions.pop(ip)        # resolved: no more requests
        for item in resolution["queue"]:        # packets leave in order of arrival
            send_frame(resolution["interface"], mac, TYPE_IPV4, item["packet"])


def send_arp_request(interface, wanted_ip):
    """Broadcast question: who has wanted_ip?"""
    mine = config["interfaces"][interface]
    request = build_arp(1, mine["mac"], mine["ip"], MAC_ZERO, wanted_ip)
    send_frame(interface, MAC_BROADCAST, TYPE_ARP, request)


def send_ipv4(packet, interface, next_hop, original=None, error_allowed=False):
    """
    Delivers a finished IPv4 packet to the next hop.
    If the MAC address is in the cache, it is sent right away. If not, the packet
    waits in the queue of that next hop while ARP asks for the address.
    'original' is the packet as it arrived (for a possible 3/1 error); None if the
    router created the packet.
    """
    entry = arp_cache.get(next_hop)
    if entry is not None and time.time() >= entry["expires"]:
        expire_entry(next_hop)                  # expired, even if the timers have not run yet
        entry = None

    if entry is not None:
        send_frame(interface, entry["mac"], TYPE_IPV4, packet)
        return

    item = {"packet": packet, "original": original, "error_allowed": error_allowed}

    if next_hop in resolutions:                 # already asking for it
        resolution = resolutions[next_hop]
        if len(resolution["queue"]) >= ARP_QUEUE_SIZE:
            drop("arp_queue", packet)           # full queue: drop, no ICMP
            return
        resolution["queue"].append(item)
        return

    resolutions[next_hop] = {"interface": interface, "started": time.time(),
                             "requests": 1, "queue": [item]}
    send_arp_request(interface, next_hop)


def expire_entry(ip):
    del arp_cache[ip]
    log("arp_expired", ip=ip_to_text(ip))


def check_timers():
    """Runs on every turn of the main loop: cache expiry, ARP retries and ARP failure."""
    now = time.time()

    for ip in list(arp_cache.keys()):
        if now >= arp_cache[ip]["expires"]:
            expire_entry(ip)

    for ip in list(resolutions.keys()):
        resolution = resolutions[ip]
        elapsed = now - resolution["started"]
        if elapsed >= 3.0:
            del resolutions[ip]
            arp_failure(ip, resolution)
        elif elapsed >= 2.0 and resolution["requests"] < 3:
            send_arp_request(resolution["interface"], ip)      # third request, at 2 s
            resolution["requests"] = 3
        elif elapsed >= 1.0 and resolution["requests"] < 2:
            send_arp_request(resolution["interface"], ip)      # second request, at 1 s
            resolution["requests"] = 2


def arp_failure(ip, resolution):
    """3 s without a reply: logs, drops the queue and tells the sources with 3/1."""
    log("arp_failed", ip=ip_to_text(ip), interface=resolution["interface"])
    for item in resolution["queue"]:
        drop("arp", item["packet"])
        if item["original"] is not None and item["error_allowed"]:
            original = item["original"]
            message_source = config["interfaces"][original["interface"]]["ip"]
            send_icmp_error(3, 1, original, message_source)


# ============================================================================
# 7. IPv4
# ============================================================================

def parse_ipv4(payload, interface):
    """
    Validates the IPv4 header. Returns a dictionary with the fields the router
    uses, or None if the header is not valid.
    """
    if len(payload) < 20:
        return None
    version = payload[0] // 16
    header_size = (payload[0] % 16) * 4          # IHL times 4 bytes
    total = read16(payload, 2)
    if version != 4:
        return None
    if header_size < 20:
        return None
    if total < header_size or total > len(payload):
        return None
    if checksum(payload[0:header_size]) != 0:
        return None

    packet = payload[0:total]                    # anything after 'total' is padding
    return {
        "bytes": packet,                         # the whole packet, as it arrived
        "header": header_size,
        "ttl": packet[8],
        "protocol": packet[9],
        "source": ip_from_bytes(packet[12:16]),
        "destination": ip_from_bytes(packet[16:20]),
        "offset": read16(packet, 6) & 0x1FFF,    # fragment offset
        "data": packet[header_size:],            # what comes after the IP header
        "interface": interface,                  # where it arrived
    }


def handle_ipv4(interface, payload, broadcast_frame):
    """The processing order, step by step."""

    # Step 1: validation
    p = parse_ipv4(payload, interface)
    if p is None:
        drop("header")
        return

    # Step 2: broadcast and multicast
    if is_broadcast_or_multicast(p["destination"]):
        drop("local", p["bytes"])
        return

    # Step 3: local delivery (an address of this router)
    if p["destination"] in config["addresses"]:
        deliver_locally(p, broadcast_frame)
        return

    # Step 4: nothing that arrives on the management interface is forwarded;
    # everything else goes through the filters.
    if interface == config["management"]:
        drop("local", p["bytes"])
        return
    rule = apply_filters(p)
    if rule != 0:
        drop("filter", p["bytes"], rule)
        return

    # Step 5: TTL
    if p["ttl"] <= 1:
        drop("ttl", p["bytes"])
        if may_send_error(p, broadcast_frame):
            send_icmp_error(11, 0, p, config["interfaces"][interface]["ip"])
        return

    # Step 6: longest-prefix match
    route = choose_route(p["destination"])
    if route is None:
        drop("no_route", p["bytes"])
        if may_send_error(p, broadcast_frame):
            send_icmp_error(3, 0, p, config["interfaces"][interface]["ip"])
        return

    # Step 7: forwarding
    counters["packets_forwarded"] += 1
    forwarded = decrement_ttl(p)
    if route["via"] is None:
        next_hop = p["destination"]             # connected network: the destination is on the link
    else:
        next_hop = route["via"]
    send_ipv4(forwarded, route["interface"], next_hop, p, may_send_error(p, broadcast_frame))


def is_broadcast_or_multicast(ip):
    if ip == 0xFFFFFFFF:                         # 255.255.255.255
        return True
    if in_network(ip, 0xE0000000, 4):            # 224.0.0.0/4
        return True
    for interface in config["interfaces"].values():
        if ip == interface["broadcast"]:
            return True
    return False


def choose_route(destination):
    """Longest prefix among connected networks and static routes, or None."""
    best = None
    for route in config["routes"]:
        if in_network(destination, route["network"], route["prefix"]):
            if best is None or route["prefix"] > best["prefix"]:
                best = route
    return best


def decrement_ttl(p):
    """Copy of the packet with TTL - 1 and a new header checksum."""
    new = bytearray(p["bytes"])
    new[8] = new[8] - 1
    new[10] = 0
    new[11] = 0
    total = checksum(new[0:p["header"]])
    new[10:12] = bytes16(total)
    return bytes(new)


def apply_filters(p):
    """
    Filters: the first rule that matches decides.
    Returns the number of the rule that DENIED the packet, or 0 if it is allowed.
    """
    for rule in config["filters"]:
        if rule_matches(rule, p):
            if rule["action"] == "deny":
                return rule["number"]
            return 0
    return 0                                     # no rule matched: allowed


def rule_matches(rule, p):
    if rule["protocol"] == "icmp" and p["protocol"] != PROTO_ICMP:
        return False
    if rule["protocol"] == "udp" and p["protocol"] != PROTO_UDP:
        return False
    if rule["source"] is not None:
        network, prefix = rule["source"]
        if not in_network(p["source"], network, prefix):
            return False
    if rule["destination"] is not None:
        network, prefix = rule["destination"]
        if not in_network(p["destination"], network, prefix):
            return False
    if rule["port"] is not None:
        # A later fragment or a short packet does not carry the UDP port: no match.
        if p["offset"] != 0 or len(p["data"]) < 4:
            return False
        if read16(p["data"], 2) != rule["port"]:
            return False
    return True


# ============================================================================
# 8. ICMP
# ============================================================================

def build_ipv4(source, destination, protocol, data):
    """Header of the packets created by the router: 20 bytes, TTL 64, id and flags 0."""
    header = bytearray(20)
    header[0] = 0x45                             # version 4, IHL 5 (20 bytes)
    header[1] = 0                                # type of service
    header[2:4] = bytes16(20 + len(data))        # total length
    # bytes 4 to 7: identification, flags and offset stay at zero
    header[8] = INITIAL_TTL
    header[9] = protocol
    header[12:16] = ip_to_bytes(source)
    header[16:20] = ip_to_bytes(destination)
    header[10:12] = bytes16(checksum(header))
    return bytes(header) + data


def build_icmp(icmp_type, code, rest):
    """ICMP message: type, code, checksum over the whole message, and the rest."""
    message = bytearray([icmp_type, code, 0, 0]) + rest
    message[2:4] = bytes16(checksum(message))
    return bytes(message)


def may_send_error(p, broadcast_frame):
    """
    RFC 1812 rules for NOT sending an error message: about another ICMP error,
    a later fragment, a broadcast frame, or a source that is not a single host.
    """
    if broadcast_frame:
        return False
    if p["offset"] != 0:
        return False
    if p["protocol"] == PROTO_ICMP and len(p["data"]) >= 1:
        if p["data"][0] in (3, 4, 5, 11, 12):    # ICMP error types
            return False
    source = p["source"]
    if source == 0:                              # 0.0.0.0
        return False
    if in_network(source, 0x7F000000, 8):        # 127.0.0.0/8
        return False
    if in_network(source, 0xE0000000, 4):        # 224.0.0.0/4 (multicast)
        return False
    if in_network(source, 0xF0000000, 4):        # 240.0.0.0/4 (includes 255.255.255.255)
        return False
    for interface in config["interfaces"].values():
        if source == interface["broadcast"]:
            return False
    return True


def send_icmp_error(icmp_type, code, p, message_source):
    """
    Error messages 11/0, 3/0, 3/1 and 3/3: 4 zero bytes, then the original IP
    header (as it arrived) with the first 8 bytes of data.
    """
    original_part = p["bytes"][0:p["header"] + 8]
    icmp = build_icmp(icmp_type, code, bytes(4) + original_part)
    packet = build_ipv4(message_source, p["source"], PROTO_ICMP, icmp)
    counters["icmp_generated"] += 1
    send_generated_packet(packet, p["interface"])


def reply_echo(p):
    """Echo reply (0/0): copies the identifier, sequence and data of the request."""
    rest = p["data"][4:]
    icmp = build_icmp(0, 0, rest)
    packet = build_ipv4(p["destination"], p["source"], PROTO_ICMP, icmp)
    counters["icmp_generated"] += 1
    send_generated_packet(packet, p["interface"])


def send_generated_packet(packet, arrival_interface):
    """
    Packets created by the router. If the question came through the management
    interface, the answer goes back through it, straight to the destination.
    Otherwise it follows the routing table, without filters and without changing
    the TTL.
    """
    destination = ip_from_bytes(packet[16:20])
    if arrival_interface == config["management"]:
        send_ipv4(packet, arrival_interface, destination)
        return
    route = choose_route(destination)
    if route is None:
        drop("no_route", packet)                # no route: only a drop, no other message
        return
    if route["via"] is None:
        next_hop = destination
    else:
        next_hop = route["via"]
    send_ipv4(packet, route["interface"], next_hop)


# ============================================================================
# 9. LOCAL DELIVERY, UDP AND HTTP
# ============================================================================

def deliver_locally(p, broadcast_frame):
    """Packet sent to an address of the router."""
    data = p["data"]
    protocol = p["protocol"]

    # Validation
    if protocol == PROTO_ICMP:
        if len(data) < 8:
            drop("header")
            return
        if data[0] == 8 and checksum(data) != 0:       # echo request with a wrong checksum
            drop("header")
            return
    if protocol == PROTO_UDP and not valid_udp(p):
        drop("header")
        return

    management_ip = config["interfaces"][config["management"]]["ip"]
    to_management = p["destination"] == management_ip
    from_management = p["interface"] == config["management"]

    # Management address reached from the data network, or the other way round
    if to_management != from_management:
        drop("local", p["bytes"])
        return

    # Echo request
    if protocol == PROTO_ICMP and data[0] == 8:
        reply_echo(p)
        return

    # UDP to port 9100 of the management address
    if protocol == PROTO_UDP and read16(data, 2) == METRICS_PORT and to_management:
        serve_http(p)
        return

    # Any other UDP -> port unreachable
    if protocol == PROTO_UDP:
        drop("local", p["bytes"])
        if may_send_error(p, broadcast_frame):
            send_icmp_error(3, 3, p, p["destination"])     # source: the address that was called
        return

    # Other ICMP messages or other protocols
    drop("local", p["bytes"])


def pseudo_header(source, destination, udp_size):
    """Pseudo-header of the UDP checksum: source, destination, zero, 17 and UDP size."""
    return ip_to_bytes(source) + ip_to_bytes(destination) + bytes([0, PROTO_UDP]) + bytes16(udp_size)


def valid_udp(p):
    """Size between 8 and what IP carries; right checksum (or zero = not sent)."""
    data = p["data"]
    if len(data) < 8:
        return False
    size = read16(data, 4)
    if size < 8 or size > len(data):
        return False
    if read16(data, 6) != 0:
        result = checksum(pseudo_header(p["source"], p["destination"], size) + data[0:size])
        if result != 0:
            return False
    return True


def build_udp(source, destination, source_port, destination_port, content):
    """UDP segment with checksum. If the result is 0, it sends 0xffff."""
    size = 8 + len(content)
    segment = bytearray(bytes16(source_port) + bytes16(destination_port) + bytes16(size) + b"\x00\x00")
    segment = segment + content
    total = checksum(pseudo_header(source, destination, size) + segment)
    if total == 0:
        total = 0xFFFF
    segment[6:8] = bytes16(total)
    return bytes(segment)


def serve_http(p):
    """Reads the request from one datagram and answers in another, from port 9100."""
    data = p["data"]
    client_port = read16(data, 0)
    size = read16(data, 4)
    request = data[8:size]

    response = answer_http(request)
    counters["http_responses"] += 1              # counted after the body is built

    segment = build_udp(p["destination"], p["source"], METRICS_PORT, client_port, response)
    packet = build_ipv4(p["destination"], p["source"], PROTO_UDP, segment)
    send_generated_packet(packet, p["interface"])


def empty_response(status):
    return ("HTTP/1.1 " + status + "\r\nContent-Length: 0\r\n\r\n").encode()


def answer_http(request):
    """Chooses the response: 200, 404, 501 or 400."""
    text = request.decode("latin-1")
    if "\r\n\r\n" not in text:                   # no empty line: malformed
        return empty_response("400 Bad Request")

    first_line = text.split("\r\n")[0]
    parts = first_line.split(" ")                # exactly 1 space between the fields
    if len(parts) != 3 or "" in parts:
        return empty_response("400 Bad Request")
    method = parts[0]
    path = parts[1]
    version = parts[2]

    if version != "HTTP/1.1" and version != "HTTP/1.0":
        return empty_response("400 Bad Request")
    if method != "GET":
        return empty_response("501 Not Implemented")
    if path != "/metrics":
        return empty_response("404 Not Found")

    body = metrics_body().encode()
    headers = ("HTTP/1.1 200 OK\r\n" +
               "Content-Type: text/plain; version=0.0.4\r\n" +
               "Content-Length: " + str(len(body)) + "\r\n" +
               "\r\n")
    return headers.encode() + body


def metrics_body():
    """Prometheus text format: '# TYPE name type' and 'name value'."""
    pending = 0
    for resolution in resolutions.values():
        pending = pending + len(resolution["queue"])

    text = ""
    for name in METRIC_ORDER:
        if name == "arp_entries":
            metric_type = "gauge"
            value = len(arp_cache)
        elif name == "arp_pending":
            metric_type = "gauge"
            value = pending
        else:
            metric_type = "counter"
            value = counters[name]
        text = text + "# TYPE " + name + " " + metric_type + "\n"
        text = text + name + " " + str(value) + "\n"
    return text


# ============================================================================
# 10. MAIN LOOP
# ============================================================================

def stop(signal_number, stack_frame):
    """SIGTERM: ends the program normally."""
    sys.exit(0)


def main():
    global config

    if len(sys.argv) != 2:
        print("usage: ./router.py CONFIG_FILE", file=sys.stderr)
        sys.exit(1)

    config = read_config(sys.argv[1])
    signal.signal(signal.SIGTERM, stop)

    # Frame counters for interfaces with other names too, to be safe.
    for name in config["interfaces"]:
        for key in ("frames_received_" + name, "frames_sent_" + name):
            if key not in counters:
                counters[key] = 0

    # One AF_PACKET socket per interface. It is created with protocol 0 (receives
    # nothing yet) and bound to the interface with ETH_P_ALL, so that no frame of
    # another interface gets in before the bind.
    socket_name = {}
    for name in config["interfaces"]:
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            s.bind((name, ETH_P_ALL))
        except OSError as error:
            print(f"could not open interface {name}: {error}", file=sys.stderr)
            sys.exit(1)
        sockets[name] = s
        socket_name[s] = name

    log("start", router=config["name"])

    socket_list = list(sockets.values())
    while True:
        # Wait for a frame on any socket, or for 50 ms.
        ready, _, _ = select.select(socket_list, [], [], SELECT_TIMEOUT)
        for s in ready:
            frame, address = s.recvfrom(65535)
            if address[2] == PACKET_OUTGOING:    # a frame sent by this program
                continue
            try:
                handle_frame(socket_name[s], frame)
            except Exception:
                debug(traceback.format_exc())    # an error in one frame does not stop the router
        check_timers()


if __name__ == "__main__":
    main()
