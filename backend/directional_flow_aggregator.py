
import csv
import subprocess
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

TSHARK = Path(r"C:\Program Files\Wireshark\tshark.exe")
PCAP = Path("../cybershield_test.pcapng")

OUTPUT = Path("directional_flows.csv")

ACTIVE_TIMEOUT = 45.0

# Approximation for our first test.
# This is NOT a confirmed CIDDS inactive-timeout value.
IDLE_TIMEOUT = 1.0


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


# CIDDS order: U, A, P, R, S, F
TCP_FLAG_BITS = [
    ("U", 0x20),
    ("A", 0x10),
    ("P", 0x08),
    ("R", 0x04),
    ("S", 0x02),
    ("F", 0x01),
]


def parse_number(value, default=0):
    if not value:
        return default

    try:
        return int(value, 0)
    except ValueError:
        try:
            return int(value)
        except ValueError:
            return default


def format_flags(flag_value, protocol):
    if protocol != "TCP":
        return "......"

    return "".join(
        letter if flag_value & bit else "."
        for letter, bit in TCP_FLAG_BITS
    )


def format_timestamp(epoch):
    return datetime.fromtimestamp(
        epoch, timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S.%f")


def create_flow(timestamp, protocol, src, dst, src_port, dst_port):
    return {
        "first_seen": timestamp,
        "last_seen": timestamp,
        "protocol": protocol,
        "src_ip": src,
        "dst_ip": dst,
        "src_port": src_port,
        "dst_port": dst_port,
        "packets": 0,
        "bytes": 0,
        "flags": 0,
        "tos": 0,
    }


def write_flow(writer, flow):
    duration = max(0.0, flow["last_seen"] - flow["first_seen"])

    writer.writerow({
        "Date first seen": format_timestamp(flow["first_seen"]),
        "Duration": round(duration, 6),
        "Proto": flow["protocol"],
        "Src IP Addr": flow["src_ip"],
        "Src Pt": flow["src_port"],
        "Dst IP Addr": flow["dst_ip"],
        "Dst Pt": flow["dst_port"],
        "Packets": flow["packets"],
        "Bytes": flow["bytes"],
        "Flows": 1,
        "Flags": format_flags(flow["flags"], flow["protocol"]),
        "Tos": flow["tos"],
    })


def main():
    if not TSHARK.exists():
        raise FileNotFoundError(f"TShark not found: {TSHARK}")

    if not PCAP.exists():
        raise FileNotFoundError(f"PCAP not found: {PCAP.resolve()}")

    command = [
        str(TSHARK),
        "-r", str(PCAP),
        "-Y", "ip && (tcp || udp)",
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-E", "occurrence=f",
    ]

    for field in FIELDS:
        command.extend(["-e", field])

    print("Reading:", PCAP.resolve())
    print("Active timeout:", ACTIVE_TIMEOUT, "seconds")
    print("Idle timeout:", IDLE_TIMEOUT, "seconds (approximation)")

    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    columns = [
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

    active_flows = OrderedDict()

    packet_count = 0
    exported_count = 0
    active_exports = 0
    idle_exports = 0

    with OUTPUT.open(
        "w", newline="", encoding="utf-8"
    ) as output_file:

        writer = csv.DictWriter(
            output_file,
            fieldnames=columns,
        )
        writer.writeheader()

        reader = csv.DictReader(process.stdout)

        for row in reader:
            src_port = row["tcp.srcport"] or row["udp.srcport"]
            dst_port = row["tcp.dstport"] or row["udp.dstport"]

            if not src_port or not dst_port:
                continue

            protocol_number = row["ip.proto"]

            if protocol_number == "6":
                protocol = "TCP"
            elif protocol_number == "17":
                protocol = "UDP"
            else:
                continue

            timestamp = float(row["frame.time_epoch"])

            src_ip = row["ip.src"]
            dst_ip = row["ip.dst"]

            src_port = int(src_port)
            dst_port = int(dst_port)

            packet_bytes = parse_number(row["ip.len"])

            if packet_bytes <= 0:
                continue

            key = (
                protocol,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
            )

            flow = active_flows.get(key)

            # A flow is finalized when either timeout is reached.
            if flow is not None:
                idle_elapsed = timestamp - flow["last_seen"]
                active_elapsed = timestamp - flow["first_seen"]

                if idle_elapsed >= IDLE_TIMEOUT:
                    write_flow(writer, flow)
                    del active_flows[key]
                    exported_count += 1
                    idle_exports += 1
                    flow = None

                elif active_elapsed >= ACTIVE_TIMEOUT:
                    write_flow(writer, flow)
                    del active_flows[key]
                    exported_count += 1
                    active_exports += 1
                    flow = None

            if flow is None:
                flow = create_flow(
                    timestamp,
                    protocol,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                )
                active_flows[key] = flow

            flow["packets"] += 1
            flow["bytes"] += packet_bytes
            flow["last_seen"] = timestamp

            if protocol == "TCP":
                flow["flags"] |= parse_number(row["tcp.flags"])

            if row["ip.dsfield"]:
                flow["tos"] = parse_number(row["ip.dsfield"])

            packet_count += 1

        # Export remaining flows at the end of the PCAP.
        for flow in active_flows.values():
            write_flow(writer, flow)
            exported_count += 1

    stderr = process.stderr.read()
    return_code = process.wait()

    if return_code != 0:
        print(stderr)
        raise RuntimeError("TShark failed.")

    print("\n========== AGGREGATION SUMMARY ==========")
    print("Packets processed:", packet_count)
    print("Directional flow records:", exported_count)
    print("Active-timeout exports:", active_exports)
    print("Idle-timeout exports:", idle_exports)
    print("Output:", OUTPUT.resolve())

    print("\n========== FIRST 10 FLOW RECORDS ==========")

    with OUTPUT.open("r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        for index, row in enumerate(reader):
            if index >= 10:
                break

            print(row)


if __name__ == "__main__":
    main()
