
import queue
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path


class LiveCapture:
    """
    CyberShield live packet capture engine.

    - Continuous TShark capture
    - IPv4 TCP/UDP directional flows
    - 45-second active timeout
    - 1-second idle timeout
    - 46-second chronological buffer
    - Thread-safe completed-flow queue

    Output uses the 12 raw CIDDS-compatible columns.
    """

    TSHARK = r"C:\Program Files\Wireshark\tshark.exe"

    ACTIVE_TIMEOUT = 45.0
    IDLE_TIMEOUT = 1.0
    CHRONOLOGICAL_BUFFER = 46.0

    FIELDS = [
        "frame.time_epoch",
        "ip.len",
        "ip.src",
        "ip.dst",
        "ip.proto",
        "ip.dsfield",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
        "tcp.flags",
    ]

    TCP_FLAG_BITS = {
        "U": 0x20,
        "A": 0x10,
        "P": 0x08,
        "R": 0x04,
        "S": 0x02,
        "F": 0x01,
    }

    RAW_COLUMNS = [
        "Date first seen",
        "Duration",
        "Proto",
        "Src IP Addr",
        "Src Pt",
        "Dst IP Addr",
        "Dst Pt",
        "Packets",
        "Bytes",
        "Flows",
        "Flags",
        "Tos",
    ]

    def __init__(self, interface=4):
        self.interface = interface

        self.active_flows = {}
        self.pending_flows = []

        self.completed_queue = queue.Queue()

        self.max_packet_time = None
        self.last_released_event_time = None

        self.stop_event = threading.Event()
        self.thread = None
        self.process = None

        self.lock = threading.RLock()

        self.running = False
        self.error = None

        self.stats = {
            "packets_captured": 0,
            "flows_created": 0,
            "flows_completed": 0,
            "flows_released": 0,
            "flows_rejected": 0,
            "unsupported_packets": 0,
        }

    @staticmethod
    def _number(value, default=0):
        if value is None or value == "":
            return default

        try:
            return int(value, 0)
        except (ValueError, TypeError):
            try:
                return int(value)
            except (ValueError, TypeError):
                return default

    @staticmethod
    def _timestamp(epoch):
        return datetime.fromtimestamp(
            epoch,
            timezone.utc
        ).isoformat(timespec="microseconds")

    def _make_flags(self, raw_flags):
        bits = self._number(raw_flags)

        return {
            letter
            for letter, mask in self.TCP_FLAG_BITS.items()
            if bits & mask
        }

    def _close_flow(self, key):
        flow = self.active_flows.pop(key)

        duration = max(
            0.0,
            flow["last_seen"] - flow["first_seen"]
        )

        flags = "".join(
            letter if letter in flow["flags"] else "."
            for letter in self.TCP_FLAG_BITS
        )

        record = {
            "Date first seen": self._timestamp(
                flow["first_seen"]
            ),
            "Duration": duration,
            "Proto": flow["protocol"],
            "Src IP Addr": flow["src_ip"],
            "Src Pt": flow["src_port"],
            "Dst IP Addr": flow["dst_ip"],
            "Dst Pt": flow["dst_port"],
            "Packets": flow["packets"],
            "Bytes": flow["bytes"],
            "Flows": 1,
            "Flags": flags,
            "Tos": flow["tos"],
            "_event_time": flow["first_seen"],
        }

        self.pending_flows.append(record)
        self.stats["flows_completed"] += 1

    def _expire_flows(self, current_time):
        expired = []

        for key, flow in self.active_flows.items():
            idle_elapsed = (
                current_time - flow["last_seen"]
            )

            active_elapsed = (
                current_time - flow["first_seen"]
            )

            if idle_elapsed >= self.IDLE_TIMEOUT:
                expired.append(key)

            elif active_elapsed >= self.ACTIVE_TIMEOUT:
                expired.append(key)

        for key in expired:
            self._close_flow(key)

    def _release_safe_flows(self):
        if self.max_packet_time is None:
            return

        watermark = (
            self.max_packet_time
            - self.CHRONOLOGICAL_BUFFER
        )

        self.pending_flows.sort(
            key=lambda flow: flow["_event_time"]
        )

        remaining = []

        for flow in self.pending_flows:
            event_time = flow["_event_time"]

            if event_time <= watermark:
                if (
                    self.last_released_event_time is not None
                    and event_time < self.last_released_event_time
                ):
                    self.stats["unsupported_packets"] += 1
                    continue

                flow.pop("_event_time")

                self.completed_queue.put(flow)

                self.last_released_event_time = event_time
                self.stats["flows_released"] += 1

            else:
                remaining.append(flow)

        self.pending_flows = remaining

    def _process_packet(self, values):
        if len(values) != len(self.FIELDS):
            return

        (
            timestamp,
            packet_length,
            src_ip,
            dst_ip,
            ip_protocol,
            tos,
            tcp_src,
            tcp_dst,
            udp_src,
            udp_dst,
            tcp_flags,
        ) = values

        try:
            event_time = float(timestamp)
        except (TypeError, ValueError):
            self.stats["unsupported_packets"] += 1
            return

        if not src_ip or not dst_ip:
            self.stats["unsupported_packets"] += 1
            return

        protocol_number = self._number(
            ip_protocol,
            -1
        )

        if protocol_number == 6:
            protocol = "TCP"
            src_port = self._number(tcp_src, -1)
            dst_port = self._number(tcp_dst, -1)

        elif protocol_number == 17:
            protocol = "UDP"
            src_port = self._number(udp_src, -1)
            dst_port = self._number(udp_dst, -1)

        else:
            self.stats["unsupported_packets"] += 1
            return

        if src_port < 0 or dst_port < 0:
            self.stats["unsupported_packets"] += 1
            return

        self.stats["packets_captured"] += 1

        if (
            self.max_packet_time is None
            or event_time > self.max_packet_time
        ):
            self.max_packet_time = event_time

        # Expire older flows before processing this packet.
        self._expire_flows(event_time)

        key = (
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
        )

        if key not in self.active_flows:
            self.active_flows[key] = {
                "first_seen": event_time,
                "last_seen": event_time,
                "protocol": protocol,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "packets": 0,
                "bytes": 0,
                "flags": set(),
                "tos": self._number(tos, 0),
            }

            self.stats["flows_created"] += 1

        flow = self.active_flows[key]

        flow["last_seen"] = max(
            flow["last_seen"],
            event_time
        )

        flow["packets"] += 1
        flow["bytes"] += self._number(
            packet_length,
            0
        )

        if protocol == "TCP":
            flow["flags"].update(
                self._make_flags(tcp_flags)
            )

        # Check flow timeouts and release safe records.
        self._expire_flows(event_time)
        self._release_safe_flows()

    def _capture_loop(self):
        command = [
            self.TSHARK,
            "-i", str(self.interface),
            "-f", "ip and (tcp or udp)",
            "-l",
            "-T", "fields",
            "-E", "separator=|",
            "-E", "quote=n",
            "-E", "header=n",
            "-E", "occurrence=f",
        ]

        for field in self.FIELDS:
            command.extend(["-e", field])

        try:
            with self.lock:
                self.running = True

            self.process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                encoding="utf-8",
                errors="replace",
            )

            while not self.stop_event.is_set():
                line = self.process.stdout.readline()

                if line:
                    values = line.rstrip(
                        "\r\n"
                    ).split("|")

                    with self.lock:
                        self._process_packet(values)

                elif self.process.poll() is not None:
                    break

                else:
                    time.sleep(0.01)

            if self.process.poll() is None:
                self.process.terminate()

            self.process.wait(timeout=5)

        except Exception as exc:
            self.error = str(exc)

            if self.process and self.process.poll() is None:
                self.process.terminate()

        finally:
            with self.lock:
                self._flush_all()
                self.running = False

            if self.process:
                if self.process.stdout:
                    self.process.stdout.close()

                if self.process.stderr:
                    self.process.stderr.close()

    def _flush_all(self):
        # Once capture stops, no additional packets can arrive.
        for key in list(self.active_flows.keys()):
            self._close_flow(key)

        self.pending_flows.sort(
            key=lambda flow: flow["_event_time"]
        )

        for flow in self.pending_flows:
            event_time = flow["_event_time"]
            flow.pop("_event_time")

            if (
                self.last_released_event_time is not None
                and event_time < self.last_released_event_time
            ):
                self.stats["flows_rejected"] += 1
                continue

            self.completed_queue.put(flow)

            self.last_released_event_time = event_time
            self.stats["flows_released"] += 1

        self.pending_flows.clear()

    def start(self):
        if self.thread and self.thread.is_alive():
            return False

        if not Path(self.TSHARK).exists():
            raise FileNotFoundError(
                f"TShark not found: {self.TSHARK}"
            )

        self.stop_event.clear()
        self.error = None

        self.thread = threading.Thread(
            target=self._capture_loop,
            daemon=True,
            name="CyberShieldLiveCapture",
        )

        self.thread.start()
        return True

    def stop(self):
        self.stop_event.set()

        if (
            self.process
            and self.process.poll() is None
        ):
            self.process.terminate()

        if self.thread:
            self.thread.join(timeout=10)

    def get_completed_flows(self, max_items=1000):
        records = []

        for _ in range(max_items):
            try:
                records.append(
                    self.completed_queue.get_nowait()
                )
            except queue.Empty:
                break

        return records


    def status(self):
        with self.lock:
            return {
                "running": self.running,
                "interface": self.interface,
                "active_flows": len(self.active_flows),
                "pending_flows": len(self.pending_flows),
                "queued_flows": self.completed_queue.qsize(),
                "remaining_completed_queue": self.completed_queue.qsize(),
                "error": self.error,

                "latest_packet_time": (
                    self._timestamp(self.max_packet_time)
                    if self.max_packet_time is not None
                    else None
                ),

                "oldest_pending_flow": (
                    self._timestamp(
                        min(
                            flow["_event_time"]
                            for flow in self.pending_flows
                        )
                    )
                    if self.pending_flows
                    else None
                ),

                "watermark": (
                    self._timestamp(
                        self.max_packet_time
                        - self.CHRONOLOGICAL_BUFFER
                    )
                    if self.max_packet_time is not None
                    else None
                ),

                **self.stats,
            }

