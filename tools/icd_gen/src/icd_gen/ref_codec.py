from __future__ import annotations

import struct
from typing import Any

from icd_gen.schema import PRIMITIVE_INFO, FieldSpec, IcdSpec

STRUCT_FMT: dict[tuple[str, str], str] = {
    ("uint8", "big"): ">B",
    ("uint8", "little"): "<B",
    ("int8", "big"): ">b",
    ("int8", "little"): "<b",
    ("uint16", "big"): ">H",
    ("uint16", "little"): "<H",
    ("int16", "big"): ">h",
    ("int16", "little"): "<h",
    ("uint32", "big"): ">I",
    ("uint32", "little"): "<I",
    ("int32", "big"): ">i",
    ("int32", "little"): "<i",
    ("uint64", "big"): ">Q",
    ("uint64", "little"): "<Q",
    ("int64", "big"): ">q",
    ("int64", "little"): "<q",
}


def crc16_ccitt_py(data: bytes, init: int = 0xFFFF) -> int:
    crc = init
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


class ReferenceCodec:
    """Independent pure-Python encoder/decoder for cross-language symmetry testing."""

    def __init__(self, spec: IcdSpec) -> None:
        self.spec = spec
        self._enums = spec.enum_map()
        self._bitfields = spec.bitfield_map()
        self._structs = spec.struct_map()
        self._msgs_by_name = {m.name: m for m in spec.messages}
        self._msgs_by_id = {m.msg_id: m for m in spec.messages}

    def encode_frame(self, msg_name: str, seq_num: int, values: dict[str, Any]) -> bytes:
        msg = self._msgs_by_name[msg_name]
        payload = bytearray()
        for f in msg.fields:
            payload.extend(self._encode_field(f, values[f.name]))
        if len(payload) > self.spec.protocol.max_payload_size:
            raise ValueError("Payload exceeds max_payload_size")

        header = struct.pack(
            ">HBBHH",
            self.spec.protocol.sync_word,
            self.spec.protocol.version,
            msg.msg_id,
            seq_num,
            len(payload),
        )
        body = header + bytes(payload)
        crc = crc16_ccitt_py(body)
        return body + struct.pack(">H", crc)

    def decode_frame(self, frame: bytes) -> dict[str, Any]:
        if len(frame) < 10:
            raise ValueError("Frame shorter than minimum 10 bytes")
        sync, version, msg_id, seq_num, payload_len = struct.unpack(">HBBHH", frame[:8])
        if sync != self.spec.protocol.sync_word:
            raise ValueError(f"Invalid sync word: 0x{sync:04X}")
        if version != self.spec.protocol.version:
            raise ValueError(f"Unsupported version: {version}")
        if msg_id not in self._msgs_by_id:
            raise ValueError(f"Unknown msg_id: 0x{msg_id:02X}")
        if len(frame) != 8 + payload_len + 2:
            raise ValueError("Frame length mismatch")

        expected_crc = struct.unpack(">H", frame[-2:])[0]
        actual_crc = crc16_ccitt_py(frame[:-2])
        if actual_crc != expected_crc:
            raise ValueError(f"CRC mismatch: got 0x{actual_crc:04X}, expected 0x{expected_crc:04X}")

        msg = self._msgs_by_id[msg_id]
        payload = memoryview(frame[8 : 8 + payload_len])
        offset = 0
        decoded_fields: dict[str, Any] = {}
        for f in msg.fields:
            val, offset = self._decode_field(f, payload, offset)
            decoded_fields[f.name] = val
        if offset != len(payload):
            raise ValueError("Trailing bytes in payload")

        return {
            "msg_name": msg.name,
            "msg_id": msg_id,
            "seq_num": seq_num,
            "fields": decoded_fields,
        }

    def _encode_field(self, f: FieldSpec, val: Any) -> bytes:
        if f.type == "array":
            assert f.element_type is not None
            assert f.max_length is not None
            items = list(val)
            if len(items) > f.max_length:
                raise ValueError(f"Array {f.name} length {len(items)} > {f.max_length}")
            out = bytearray(struct.pack(">B", len(items)))
            elem_spec = FieldSpec(name=f.name, type=f.element_type, endian=f.endian)
            for item in items:
                out.extend(self._encode_field(elem_spec, item))
            return bytes(out)

        if f.type in PRIMITIVE_INFO:
            _, t_min, t_max, _ = PRIMITIVE_INFO[f.type]
            iv = int(val)
            if not (t_min <= iv <= t_max):
                raise ValueError(f"Value {iv} outside {f.type}")
            if f.min is not None and iv < f.min:
                raise ValueError(f"Value {iv} < min {f.min}")
            if f.max is not None and iv > f.max:
                raise ValueError(f"Value {iv} > max {f.max}")
            return struct.pack(STRUCT_FMT[(f.type, f.endian)], iv)

        if f.type in self._enums:
            en = self._enums[f.type]
            name_to_val = {v.name: v.value for v in en.values}
            raw_v = name_to_val[val] if isinstance(val, str) else int(val)
            if raw_v not in {v.value for v in en.values}:
                raise ValueError(f"Invalid enum value {val} for {f.type}")
            return struct.pack(STRUCT_FMT[(en.underlying_type, f.endian)], raw_v)

        bf_resolved = self.spec.resolve_bitfield(f)
        if bf_resolved is not None:
            _, underlying_type, bit_members, _, _ = bf_resolved
            raw = 0
            if isinstance(val, int):
                raw = val
            else:
                for m in bit_members:
                    mv = int(val.get(m.name, 0))
                    max_m = (1 << m.bit_width) - 1
                    if not (0 <= mv <= max_m):
                        raise ValueError(f"Bitfield member {m.name} out of range")
                    raw |= mv << m.bit_offset
            return struct.pack(STRUCT_FMT[(underlying_type, f.endian)], raw)

        if f.type in self._structs:
            st = self._structs[f.type]
            out = bytearray()
            for sf in st.fields:
                out.extend(self._encode_field(sf, val[sf.name]))
            return bytes(out)

        raise ValueError(f"Unsupported field type {f.type}")

    def _decode_field(self, f: FieldSpec, buf: memoryview, offset: int) -> tuple[Any, int]:
        if f.type == "array":
            assert f.element_type is not None
            assert f.max_length is not None
            if offset + 1 > len(buf):
                raise ValueError("Unexpected EOF reading array count")
            count = struct.unpack_from(">B", buf, offset)[0]
            offset += 1
            if count > f.max_length:
                raise ValueError(f"Array count {count} > max_length {f.max_length}")
            items = []
            elem_spec = FieldSpec(name=f.name, type=f.element_type, endian=f.endian)
            for _ in range(count):
                item, offset = self._decode_field(elem_spec, buf, offset)
                items.append(item)
            return items, offset

        if f.type in PRIMITIVE_INFO:
            sz = PRIMITIVE_INFO[f.type][0]
            if offset + sz > len(buf):
                raise ValueError("Unexpected EOF")
            iv = struct.unpack_from(STRUCT_FMT[(f.type, f.endian)], buf, offset)[0]
            offset += sz
            if f.min is not None and iv < f.min:
                raise ValueError(f"Decoded value {iv} < min {f.min}")
            if f.max is not None and iv > f.max:
                raise ValueError(f"Decoded value {iv} > max {f.max}")
            return iv, offset

        if f.type in self._enums:
            en = self._enums[f.type]
            sz = PRIMITIVE_INFO[en.underlying_type][0]
            if offset + sz > len(buf):
                raise ValueError("Unexpected EOF")
            raw_v = struct.unpack_from(STRUCT_FMT[(en.underlying_type, f.endian)], buf, offset)[0]
            offset += sz
            val_to_name = {v.value: v.name for v in en.values}
            if raw_v not in val_to_name:
                raise ValueError(f"Invalid enum raw value {raw_v} for {f.type}")
            return val_to_name[raw_v], offset

        bf_resolved = self.spec.resolve_bitfield(f)
        if bf_resolved is not None:
            _, underlying_type, bit_members, _, _ = bf_resolved
            sz = PRIMITIVE_INFO[underlying_type][0]
            if offset + sz > len(buf):
                raise ValueError("Unexpected EOF")
            raw_v = struct.unpack_from(STRUCT_FMT[(underlying_type, f.endian)], buf, offset)[0]
            offset += sz
            members: dict[str, Any] = {}
            for m in bit_members:
                mask = (1 << m.bit_width) - 1
                extracted = (raw_v >> m.bit_offset) & mask
                members[m.name] = bool(extracted) if m.bit_width == 1 else extracted
            return members, offset

        if f.type in self._structs:
            st = self._structs[f.type]
            obj: dict[str, Any] = {}
            for sf in st.fields:
                obj[sf.name], offset = self._decode_field(sf, buf, offset)
            return obj, offset

        raise ValueError(f"Unsupported field type {f.type}")


def build_golden_vectors(spec: IcdSpec) -> list[dict[str, Any]]:
    codec = ReferenceCodec(spec)
    cases: list[tuple[str, int, dict[str, Any]]] = [
        ("Heartbeat", 1, {"uptime_ms": 12345678, "current_mode": "Armed"}),
        ("SetModeCmd", 42, {"target_mode": "Running", "safety_key": 0x5A5A}),
        (
            "WriteParamsCmd",
            100,
            {
                "apply_immediately": 1,
                "params": [
                    {"param_id": 1, "param_value": -10000},
                    {"param_id": 500, "param_value": 0},
                    {"param_id": 1000, "param_value": 9999},
                ],
            },
        ),
        (
            "CommandAck",
            101,
            {
                "ack_seq_num": 100,
                "ref_msg_id": 0x11,
                "status": "Ok",
                "resulting_mode": "Running",
            },
        ),
        (
            "SensorTelemetry",
            65535,
            {
                "timestamp_us": 9876543210123,
                "status_flags": {
                    "power_good": True,
                    "sensor_ready": True,
                    "over_temp_warn": False,
                    "comm_degraded": True,
                    "active_bank": 2,
                    "reserved": 0,
                },
                "mode": "Running",
                "temperature_cdeg": -1234,
                "position_mm": -250000,
                "voltage_mv": 24150,
            },
        ),
    ]
    vectors: list[dict[str, Any]] = []
    for msg_name, seq_num, fields in cases:
        raw = codec.encode_frame(msg_name, seq_num, fields)
        vectors.append(
            {
                "msg_name": msg_name,
                "seq_num": seq_num,
                "fields": fields,
                "hex": raw.hex(),
            }
        )
    return vectors
