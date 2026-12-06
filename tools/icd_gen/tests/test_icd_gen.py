from __future__ import annotations

import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from icd_gen.cli import main
from icd_gen.codegen import generate_all
from icd_gen.ref_codec import ReferenceCodec, build_golden_vectors, crc16_ccitt_py
from icd_gen.schema import IcdSpec, load_icd

REPO_ROOT = Path(__file__).resolve().parents[3]
ICD_PATH = REPO_ROOT / "icd" / "device_protocol.yaml"


def test_crc16_ccitt_standard_vector() -> None:
    assert crc16_ccitt_py(b"123456789") == 0x29B1


def test_load_icd_and_generate_artifacts(tmp_path: Path) -> None:
    spec = load_icd(ICD_PATH)
    assert spec.protocol.sync_word == 0xAA55
    assert len(spec.messages) == 5

    cpp_out = tmp_path / "messages.hpp"
    doc_out = tmp_path / "icd_spec.md"
    lua_out = tmp_path / "device_protocol.lua"

    generate_all(spec, cpp_out, doc_out, lua_out)

    assert cpp_out.exists()
    cpp_text = cpp_out.read_text(encoding="utf-8")
    assert "namespace icd_poc::icd" in cpp_text
    assert "struct SensorTelemetry" in cpp_text
    assert "read_i16_le" in cpp_text  # Little-endian temperature_cdeg

    doc_text = doc_out.read_text(encoding="utf-8")
    assert "DeviceControlProtocol" in doc_text
    assert "WriteParamsCmd" in doc_text

    lua_text = lua_out.read_text(encoding="utf-8")
    assert 'Proto("icd_poc"' in lua_text
    assert "add_le" in lua_text


def test_schema_rejects_overlapping_bitfields() -> None:
    bad_raw = {
        "protocol": {
            "name": "BadProto",
            "namespace": "bad",
            "dissector_name": "bad",
            "sync_word": 0xAA55,
            "version": 1,
            "max_payload_size": 64,
            "default_tcp_port": 10000,
            "default_udp_port": 10001,
            "crc": "CRC16_CCITT",
        },
        "bitfields": [
            {
                "name": "OverlapFlags",
                "underlying_type": "uint8",
                "fields": [
                    {"name": "a", "bit_offset": 0, "bit_width": 3},
                    {"name": "b", "bit_offset": 2, "bit_width": 2},
                ],
            }
        ],
        "messages": [
            {
                "name": "Dummy",
                "msg_id": 1,
                "channel": "UDP",
                "direction": "Bidirectional",
                "fields": [{"name": "flags", "type": "OverlapFlags"}],
            }
        ],
    }
    with pytest.raises(ValidationError, match="overlaps"):
        IcdSpec.model_validate(bad_raw)


def test_schema_rejects_payload_exceeding_protocol_max() -> None:
    bad_raw = {
        "protocol": {
            "name": "SmallProto",
            "namespace": "small",
            "dissector_name": "small",
            "sync_word": 0xAA55,
            "version": 1,
            "max_payload_size": 4,
            "default_tcp_port": 10000,
            "default_udp_port": 10001,
            "crc": "CRC16_CCITT",
        },
        "messages": [
            {
                "name": "TooBig",
                "msg_id": 1,
                "channel": "TCP",
                "direction": "Bidirectional",
                "fields": [{"name": "val", "type": "uint64"}],
            }
        ],
    }
    with pytest.raises(ValidationError, match="max_payload_size"):
        IcdSpec.model_validate(bad_raw)


def test_reference_codec_roundtrip_and_errors() -> None:
    spec = load_icd(ICD_PATH)
    codec = ReferenceCodec(spec)

    for vec in build_golden_vectors(spec):
        raw = bytes.fromhex(vec["hex"])
        decoded = codec.decode_frame(raw)
        assert decoded["msg_name"] == vec["msg_name"]
        assert decoded["seq_num"] == vec["seq_num"]
        assert decoded["fields"] == vec["fields"]

    # Corrupt CRC must fail
    good = bytearray(bytes.fromhex(build_golden_vectors(spec)[0]["hex"]))
    good[-1] ^= 0xFF
    with pytest.raises(ValueError, match="CRC mismatch"):
        codec.decode_frame(bytes(good))

    # Out of range field must fail
    with pytest.raises(ValueError, match="min|max|outside"):
        codec.encode_frame(
            "SensorTelemetry",
            1,
            {
                "timestamp_us": 1,
                "status_flags": {},
                "mode": "Idle",
                "temperature_cdeg": 20000,  # max is 15000
                "position_mm": 0,
                "voltage_mv": 12000,
            },
        )


def test_cli_verify_hex() -> None:
    spec = load_icd(ICD_PATH)
    vec = build_golden_vectors(spec)[1]
    rc = main(
        [
            "verify-hex",
            "--icd",
            str(ICD_PATH),
            "--expected-msg",
            vec["msg_name"],
            "--expected-seq",
            str(vec["seq_num"]),
            "--hex",
            vec["hex"],
        ]
    )
    assert rc == 0


def _assert_valid_packet_beta_blocks(markdown_text: str, min_expected_blocks: int) -> None:
    mermaid_blocks = re.findall(r"```mermaid\n(.*?)```", markdown_text, flags=re.DOTALL)
    packet_blocks = [b for b in mermaid_blocks if "packet-beta" in b]
    assert len(packet_blocks) >= min_expected_blocks

    line_re = re.compile(r'^(\d+)(?:-(\d+))?:\s*"([^"]+)"$')
    for block in packet_blocks:
        lines = [ln.strip() for ln in block.strip().splitlines() if ln.strip()]
        # Skip optional YAML frontmatter (--- ... ---)
        if lines[0] == "---":
            end_fm = lines.index("---", 1)
            lines = lines[end_fm + 1 :]
        assert lines[0] == "packet-beta"

        expected_bit = 0
        for row in lines[1:]:
            m = line_re.match(row)
            assert m is not None, f"Invalid packet-beta line syntax: {row}"
            start_b = int(m.group(1))
            end_b = int(m.group(2)) if m.group(2) is not None else start_b
            assert start_b == expected_bit, f"Bit gap/overlap at '{row}': expected {expected_bit}"
            assert end_b >= start_b
            expected_bit = end_b + 1


def test_generated_and_doc_packet_beta_bit_continuity(tmp_path: Path) -> None:
    spec = load_icd(ICD_PATH)
    cpp_out = tmp_path / "messages.hpp"
    doc_out = tmp_path / "icd_spec.md"
    lua_out = tmp_path / "device_protocol.lua"
    generate_all(spec, cpp_out, doc_out, lua_out)

    # 1 common frame + 1 bitfield + 1 struct + 5 messages = 8 packet-beta diagrams
    _assert_valid_packet_beta_blocks(doc_out.read_text(encoding="utf-8"), min_expected_blocks=8)

    design_doc = REPO_ROOT / "docs" / "design" / "icd_and_codec.md"
    _assert_valid_packet_beta_blocks(design_doc.read_text(encoding="utf-8"), min_expected_blocks=2)
