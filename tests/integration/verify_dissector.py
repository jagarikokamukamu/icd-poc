from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from icd_gen.schema import load_icd


def _iter_icd_layers(packets: list[dict[str, Any]], proto_key: str) -> list[dict[str, Any]]:
    layers_found: list[dict[str, Any]] = []
    for pkt in packets:
        pkt_layers = pkt.get("_source", {}).get("layers", {})
        if proto_key not in pkt_layers:
            continue
        entry = pkt_layers[proto_key]
        if isinstance(entry, list):
            layers_found.extend(entry)
        elif isinstance(entry, dict):
            layers_found.append(entry)
    return layers_found


def _find_value_recursive(node: Any, target_key: str) -> Any:
    if isinstance(node, dict):
        if target_key in node:
            return node[target_key]
        for v in node.values():
            res = _find_value_recursive(v, target_key)
            if res is not None:
                return res
    elif isinstance(node, list):
        for item in node:
            res = _find_value_recursive(item, target_key)
            if res is not None:
                return res
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify PCAP decoding via generated Wireshark Lua dissector")
    parser.add_argument("--pcap", required=True, type=Path)
    parser.add_argument("--lua", required=True, type=Path)
    parser.add_argument("--icd", required=True, type=Path)
    parser.add_argument("--tshark", default="tshark")
    args = parser.parse_args()

    if not args.pcap.exists():
        sys.stderr.write(f"PCAP file does not exist: {args.pcap}\n")
        return 1

    spec = load_icd(args.icd)
    proto_key = spec.protocol.dissector_name

    cmd = [
        args.tshark,
        "-r",
        str(args.pcap),
        "-X",
        f"lua_script:{args.lua}",
        "-o",
        "tcp.desegment_tcp_streams:TRUE",
        "-T",
        "json",
    ]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        # Wireshark/tshark disables Lua plugins when running as root (UID 0) for security;
        # drop privileges to the unprivileged 'ubuntu' user when invoked inside a root container.
        cmd = ["runuser", "-u", "ubuntu", "--", *cmd]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        sys.stderr.write(f"tshark failed (rc={proc.returncode}):\n{proc.stderr}\n")
        return 1

    packets = json.loads(proc.stdout)
    icd_frames = _iter_icd_layers(packets, proto_key)
    if not icd_frames:
        sys.stderr.write("No frames were decoded by the generated Lua dissector!\n")
        return 1

    seen_msg_ids: set[int] = set()
    saw_reassembled_write_params = False
    saw_le_negative_temp = False

    for frame in icd_frames:
        raw_id = frame.get(f"{proto_key}.msg_id")
        if raw_id is None:
            sys.stderr.write(f"Missing msg_id in decoded frame: {frame}\n")
            return 1
        msg_id = int(str(raw_id), 0)
        seen_msg_ids.add(msg_id)

        crc_valid = str(frame.get(f"{proto_key}.crc_valid", "")).lower()
        if crc_valid not in ("1", "true"):
            sys.stderr.write(f"CRC marked invalid in frame (msg_id=0x{msg_id:02X}): {frame}\n")
            return 1

        if msg_id == 0x11:  # WriteParamsCmd (split across 2 TCP segments in PCAP!)
            cnt = _find_value_recursive(frame, f"{proto_key}.writeparamscmd.params_count")
            if str(cnt) == "3":
                saw_reassembled_write_params = True

        if msg_id == 0x20:  # SensorTelemetry (UDP with little-endian negative int16)
            temp = _find_value_recursive(frame, f"{proto_key}.sensortelemetry.temperature_cdeg")
            if str(temp) == "-1234":
                saw_le_negative_temp = True

    expected_ids = {m.msg_id for m in spec.messages}
    missing = expected_ids - seen_msg_ids
    if missing:
        missing_hex = ", ".join(f"0x{x:02X}" for x in sorted(missing))
        sys.stderr.write(f"Missing expected message IDs in decoded PCAP: {missing_hex}\n")
        return 1

    if not saw_reassembled_write_params:
        sys.stderr.write("Failed to verify TCP stream reassembly for split WriteParamsCmd!\n")
        return 1

    if not saw_le_negative_temp:
        sys.stderr.write("Failed to verify little-endian negative temperature (-1234) in SensorTelemetry!\n")
        return 1

    print(
        f"Verified {len(icd_frames)} ICD frames across all {len(expected_ids)} message types "
        f"(including TCP reassembly and LE bitfield/signed decoding)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
