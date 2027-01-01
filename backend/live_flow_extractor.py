
import csv
import subprocess
from collections import defaultdict
from pathlib import Path

TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
PCAP = Path("../cybershield_test.pcapng")
OUTPUT = Path("../live_packet_export.csv")

FIELDS = [
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.flags",
]

def main():
    if not Path(TSHARK).exists():
        raise FileNotFoundError(f"TShark not found: {TSHARK}")

    if not PCAP.exists():
        raise FileNotFoundError(f"Capture file not found: {PCAP}")

    command = [
        TSHARK,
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

    print("Reading packets from:", PCAP)

    with OUTPUT.open("w", newline="", encoding="utf-8") as file:
        process = subprocess.run(
            command,
            stdout=file,
            stderr=subprocess.PIPE,
            text=True
        )

    if process.returncode != 0:
        print(process.stderr)
        raise RuntimeError("TShark export failed.")

    packet_count = 0
    flows = defaultdict(lambda: {
        "packets": 0,
        "bytes": 0,
        "first_seen": None,
        "last_seen": None,
    })

    with OUTPUT.open("r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        for row in reader:
            src_port = row["tcp.srcport"] or row["udp.srcport"]
            dst_port = row["tcp.dstport"] or row["udp.dstport"]

            if not src_port or not dst_port:
                continue

            protocol = row["ip.proto"]
            src_ip = row["ip.src"]
            dst_ip = row["ip.dst"]
            timestamp = float(row["frame.time_epoch"])
            size = int(row["frame.len"])

            key = (
                protocol,
                src_ip,
                dst_ip,
                int(src_port),
                int(dst_port),
            )

            flow = flows[key]
            flow["packets"] += 1
            flow["bytes"] += size

            if flow["first_seen"] is None:
                flow["first_seen"] = timestamp

            flow["last_seen"] = timestamp
            packet_count += 1

    print("\n========== CAPTURE SUMMARY ==========")
    print("Packets processed:", packet_count)
    print("Directional flows:", len(flows))

    print("\n========== FIRST 10 FLOWS ==========")

    for index, (key, flow) in enumerate(flows.items()):
        if index >= 10:
            break

        protocol, src, dst, src_port, dst_port = key
        duration = flow["last_seen"] - flow["first_seen"]

        print({
            "protocol": "TCP" if protocol == "6" else "UDP",
            "source": f"{src}:{src_port}",
            "destination": f"{dst}:{dst_port}",
            "packets": flow["packets"],
            "bytes": flow["bytes"],
            "duration": round(duration, 6),
        })

    print("\nPacket export saved to:", OUTPUT.resolve())


if __name__ == "__main__":
    main()
