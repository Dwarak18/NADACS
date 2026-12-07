from collections import OrderedDict
from datetime import datetime, timezone
from threading import Lock
from time import sleep, time


def iso_time(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


class FlowCollector:
    def __init__(self, agent_id, segment, emit):
        self.agent_id = agent_id
        self.segment = segment
        self.emit = emit
        self.active = OrderedDict()
        self.clock = 0
        self.lock = Lock()

    def collect(self, packet):
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.inet6 import IPv6

        ip = packet.getlayer(IP) or packet.getlayer(IPv6)
        if ip is None:
            return
        transport = ip.payload
        while ip.version == 6 and transport.name.startswith("IPv6 Extension Header"):
            transport = transport.payload
        if isinstance(transport, (TCP, UDP)):
            protocol = "TCP" if isinstance(transport, TCP) else "UDP"
            src_port, dst_port = transport.sport, transport.dport
        else:
            protocol = "IP"
            src_port = dst_port = 0
        key = (ip.src, ip.dst, src_port, dst_port, protocol)
        timestamp = float(packet.time)
        with self.lock:
            self._expire(timestamp)
            record = self.active.get(key)
            if record is None:
                if len(self.active) >= 4096:
                    self._emit(self.active.popitem(last=False)[1])
                record = {
                    "agent_id": self.agent_id,
                    "segment": self.segment,
                    "src_ip": ip.src,
                    "dst_ip": ip.dst,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "bytes": 0,
                    "packets": 0,
                    "first": timestamp,
                    "last": timestamp,
                    "inter_arrival_ms": 0.0,
                    "tcp_flags": set(),
                }
                self.active[key] = record
            if isinstance(transport, TCP):
                record["tcp_flags"].update(
                    name for flag, name in (
                        ("S", "SYN"), ("A", "ACK"), ("F", "FIN"), ("R", "RST"),
                        ("P", "PSH"), ("U", "URG"), ("E", "ECE"), ("C", "CWR"),
                    ) if flag in str(transport.flags)
                )
            if record["packets"]:
                record["inter_arrival_ms"] += max(0, timestamp - record["last"]) * 1000
            record["first"] = min(timestamp, record["first"])
            record["last"] = max(timestamp, record["last"])
            record["bytes"] += len(ip)
            record["packets"] += 1
            if {"FIN", "RST"} & record["tcp_flags"] or record["last"] - record["first"] >= 30:
                self._emit(self.active.pop(key))

    def expire(self, timestamp):
        with self.lock:
            self._expire(timestamp)

    def _expire(self, timestamp):
        # Sweep at most once per second, including when a live interface goes idle.
        if timestamp < self.clock + 1:
            return
        self.clock = timestamp
        expired = [key for key, record in self.active.items() if timestamp - record["last"] >= 5]
        for key in expired:
            self._emit(self.active.pop(key))

    def finish(self):
        with self.lock:
            while self.active:
                self._emit(self.active.popitem(last=False)[1])

    def _emit(self, record):
        first = record.pop("first")
        last = record.pop("last")
        gap = record.pop("inter_arrival_ms")
        record.update({
            "start_time": iso_time(first),
            "end_time": iso_time(last),
            "duration_ms": round((last - first) * 1000),
            "tcp_flags": sorted(record["tcp_flags"]),
            "metadata": {
                "encrypted": 443 in (record["src_port"], record["dst_port"]),
                "mean_inter_arrival_ms": round(gap / max(1, record["packets"] - 1), 2),
            },
        })
        self.emit(record)


def read_pcap(path, collector):
    from scapy.all import PcapReader

    with PcapReader(str(path)) as packets:
        for packet in packets:
            collector.collect(packet)


def listen(interface, collector):
    from scapy.all import AsyncSniffer

    sniffer = AsyncSniffer(iface=interface, prn=collector.collect, store=False)
    sniffer.start()
    try:
        while sniffer.thread.is_alive():
            sleep(1)
            collector.expire(time())
    finally:
        if sniffer.running and sniffer.thread.is_alive():
            sniffer.stop()
        sniffer.join()
