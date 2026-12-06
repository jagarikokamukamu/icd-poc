from __future__ import annotations

import html
from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from icd_gen.schema import (
    PRIMITIVE_INFO,
    BitFieldMemberSpec,
    BitfieldUnderlyingType,
    FieldSpec,
    IcdSpec,
    MessageSpec,
    StructSpec,
)

READER_WRITER_FN: dict[tuple[str, str], tuple[str, str]] = {
    ("uint8", "big"): ("write_u8", "read_u8"),
    ("uint8", "little"): ("write_u8", "read_u8"),
    ("int8", "big"): ("write_i8", "read_i8"),
    ("int8", "little"): ("write_i8", "read_i8"),
    ("uint16", "big"): ("write_u16_be", "read_u16_be"),
    ("uint16", "little"): ("write_u16_le", "read_u16_le"),
    ("int16", "big"): ("write_i16_be", "read_i16_be"),
    ("int16", "little"): ("write_i16_le", "read_i16_le"),
    ("uint32", "big"): ("write_u32_be", "read_u32_be"),
    ("uint32", "little"): ("write_u32_le", "read_u32_le"),
    ("int32", "big"): ("write_i32_be", "read_i32_be"),
    ("int32", "little"): ("write_i32_le", "read_i32_le"),
    ("uint64", "big"): ("write_u64_be", "read_u64_be"),
    ("uint64", "little"): ("write_u64_le", "read_u64_le"),
    ("int64", "big"): ("write_i64_be", "read_i64_be"),
    ("int64", "little"): ("write_i64_le", "read_i64_le"),
}

LUA_FIELD_CTOR: dict[str, str] = {
    "uint8": "uint8",
    "int8": "int8",
    "uint16": "uint16",
    "int16": "int16",
    "uint32": "uint32",
    "int32": "int32",
    "uint64": "uint64",
    "int64": "int64",
}


def _cpp_literal(val: int, prim_type: str) -> str:
    if prim_type == "uint64":
        return f"{val}ULL"
    if prim_type == "int64":
        return f"{val}LL"
    if prim_type == "uint32":
        return f"{val}U"
    if prim_type == "int32":
        return "(-2147483647 - 1)" if val == -(1 << 31) else f"{val}"
    return f"static_cast<{PRIMITIVE_INFO[prim_type][3]}>({val})"


@dataclass
class BitFieldMemberRenderCtx:
    name: str
    bit_offset: int
    bit_width: int
    bit_range_str: str
    mask_hex: str
    mask_doc_hex: str
    max_val: int
    description: str


@dataclass
class BitFieldRenderCtx:
    name: str
    field_name: str
    qualified_cpp_name: str
    underlying_type: str
    cpp_underlying: str
    description: str
    is_inline: bool
    register_svg: str
    fields: list[BitFieldMemberRenderCtx]


@dataclass
class DocFieldRow:
    offset_str: str
    name: str
    type_str: str
    endian_str: str
    range_str: str
    description: str


@dataclass
class LuaProtoFieldDef:
    var_name: str
    decl: str


@dataclass
class EnumRenderCtx:
    name: str
    underlying_type: str
    cpp_underlying: str
    description: str
    values: list[object]


@dataclass
class StructRenderCtx:
    name: str
    description: str
    packet_diagram: str
    inline_bitfields: list[BitFieldRenderCtx]
    fields: list[CppFieldContext]
    doc_fields: list[DocFieldRow]


@dataclass
class MessageRenderCtx:
    name: str
    msg_id: int
    channel: str
    direction: str
    description: str
    size_str: str
    frame_size_str: str
    packet_diagram: str
    inline_bitfields: list[BitFieldRenderCtx]
    expanded_bitfields: list[BitFieldRenderCtx]
    fields: list[CppFieldContext]
    doc_fields: list[DocFieldRow]
    lua_dissect_body: str


class CppFieldContext:
    def __init__(self, spec: IcdSpec, field: FieldSpec) -> None:
        self.spec = spec
        self.field = field
        self.name = field.name
        self.is_array = field.type == "array"
        self.max_length = field.max_length or 0

        if self.is_array:
            assert field.element_type is not None
            self.elem_cpp_type = self._cpp_type_for(field.element_type)
            self.cpp_type = ""
            self.default_expr = ""
        elif field.type == "bitfield":
            self.elem_cpp_type = ""
            self.cpp_type = field.inline_type_name()
            self.default_expr = "{}"
        else:
            self.elem_cpp_type = ""
            self.cpp_type = self._cpp_type_for(field.type)
            self.default_expr = self._default_expr_for(field)

    def _cpp_type_for(self, type_name: str) -> str:
        if type_name in PRIMITIVE_INFO:
            return PRIMITIVE_INFO[type_name][3]
        return type_name

    def _default_expr_for(self, f: FieldSpec) -> str:
        if f.type in PRIMITIVE_INFO:
            default_v = 0
            if f.min is not None and default_v < f.min:
                default_v = f.min
            if f.max is not None and default_v > f.max:
                default_v = f.max
            return _cpp_literal(default_v, f.type)
        enums = self.spec.enum_map()
        if f.type in enums:
            first_member = enums[f.type].values[0].name
            return f"{f.type}::{first_member}"
        return "{}"

    def _scalar_encode_lines(
        self,
        field_obj: FieldSpec,
        expr: str,
    ) -> str:
        type_name = field_obj.type
        endian = field_obj.endian
        min_v = field_obj.min
        max_v = field_obj.max
        lines: list[str] = []

        if type_name in PRIMITIVE_INFO:
            _, t_min, t_max, _ = PRIMITIVE_INFO[type_name]
            if min_v is not None and min_v > t_min:
                lines.append(
                    f"    if ({expr} < {_cpp_literal(min_v, type_name)}) {{\n"
                    f"        return ::icd_poc::Result<void>::err(::icd_poc::ErrorCode::ValueOutOfRange);\n"
                    f"    }}"
                )
            if max_v is not None and max_v < t_max:
                lines.append(
                    f"    if ({expr} > {_cpp_literal(max_v, type_name)}) {{\n"
                    f"        return ::icd_poc::Result<void>::err(::icd_poc::ErrorCode::ValueOutOfRange);\n"
                    f"    }}"
                )
            w_fn, _ = READER_WRITER_FN[(type_name, endian)]
            lines.append(
                f"    if (auto r = writer.{w_fn}({expr}); r.is_err()) {{\n"
                f"        return r;\n"
                f"    }}"
            )
            return "\n".join(lines)

        if type_name in self.spec.enum_map():
            en = self.spec.enum_map()[type_name]
            u_cpp = PRIMITIVE_INFO[en.underlying_type][3]
            w_fn, _ = READER_WRITER_FN[(en.underlying_type, endian)]
            lines.append(
                f"    if (!is_valid_{type_name}(static_cast<{u_cpp}>({expr}))) {{\n"
                f"        return ::icd_poc::Result<void>::err(::icd_poc::ErrorCode::InvalidEnumValue);\n"
                f"    }}\n"
                f"    if (auto r = writer.{w_fn}(static_cast<{u_cpp}>({expr})); r.is_err()) {{\n"
                f"        return r;\n"
                f"    }}"
            )
            return "\n".join(lines)

        bf_resolved = self.spec.resolve_bitfield(field_obj)
        if bf_resolved is not None:
            _, underlying_type, _, _, _ = bf_resolved
            w_fn, _ = READER_WRITER_FN[(underlying_type, endian)]
            lines.append(
                f"    if (auto r = writer.{w_fn}(({expr}).raw); r.is_err()) {{\n"
                f"        return r;\n"
                f"    }}"
            )
            return "\n".join(lines)

        if type_name in self.spec.struct_map():
            lines.append(
                f"    if (auto r = encode_{type_name}({expr}, writer); r.is_err()) {{\n"
                f"        return r;\n"
                f"    }}"
            )
            return "\n".join(lines)

        raise ValueError(f"Unsupported type {type_name}")

    def _scalar_decode_lines(
        self,
        field_obj: FieldSpec,
        lhs: str,
        ret_type: str,
    ) -> str:
        type_name = field_obj.type
        endian = field_obj.endian
        min_v = field_obj.min
        max_v = field_obj.max

        if type_name in PRIMITIVE_INFO:
            _, t_min, t_max, _ = PRIMITIVE_INFO[type_name]
            _, r_fn = READER_WRITER_FN[(type_name, endian)]
            checks = ""
            if min_v is not None and min_v > t_min:
                checks += (
                    f"        if (r.value() < {_cpp_literal(min_v, type_name)}) {{\n"
                    f"            return ::icd_poc::Result<{ret_type}>::err(::icd_poc::ErrorCode::ValueOutOfRange);\n"
                    f"        }}\n"
                )
            if max_v is not None and max_v < t_max:
                checks += (
                    f"        if (r.value() > {_cpp_literal(max_v, type_name)}) {{\n"
                    f"            return ::icd_poc::Result<{ret_type}>::err(::icd_poc::ErrorCode::ValueOutOfRange);\n"
                    f"        }}\n"
                )
            return (
                f"    {{\n"
                f"        auto r = reader.{r_fn}();\n"
                f"        if (r.is_err()) {{\n"
                f"            return ::icd_poc::Result<{ret_type}>::err(r.error());\n"
                f"        }}\n"
                f"{checks}"
                f"        {lhs} = r.value();\n"
                f"    }}"
            )

        if type_name in self.spec.enum_map():
            en = self.spec.enum_map()[type_name]
            _, r_fn = READER_WRITER_FN[(en.underlying_type, endian)]
            return (
                f"    {{\n"
                f"        auto r = reader.{r_fn}();\n"
                f"        if (r.is_err()) {{\n"
                f"            return ::icd_poc::Result<{ret_type}>::err(r.error());\n"
                f"        }}\n"
                f"        if (!is_valid_{type_name}(r.value())) {{\n"
                f"            return ::icd_poc::Result<{ret_type}>::err(::icd_poc::ErrorCode::InvalidEnumValue);\n"
                f"        }}\n"
                f"        {lhs} = static_cast<{type_name}>(r.value());\n"
                f"    }}"
            )

        bf_resolved = self.spec.resolve_bitfield(field_obj)
        if bf_resolved is not None:
            _, underlying_type, _, _, _ = bf_resolved
            _, r_fn = READER_WRITER_FN[(underlying_type, endian)]
            return (
                f"    {{\n"
                f"        auto r = reader.{r_fn}();\n"
                f"        if (r.is_err()) {{\n"
                f"            return ::icd_poc::Result<{ret_type}>::err(r.error());\n"
                f"        }}\n"
                f"        {lhs}.raw = r.value();\n"
                f"    }}"
            )

        if type_name in self.spec.struct_map():
            return (
                f"    {{\n"
                f"        auto r = decode_{type_name}(reader);\n"
                f"        if (r.is_err()) {{\n"
                f"            return ::icd_poc::Result<{ret_type}>::err(r.error());\n"
                f"        }}\n"
                f"        {lhs} = r.value();\n"
                f"    }}"
            )

        raise ValueError(f"Unsupported type {type_name}")

    def encode_stmt(self, expr: str) -> str:
        return self._scalar_encode_lines(self.field, expr)

    def decode_stmt(self, lhs: str, ret_type: str) -> str:
        return self._scalar_decode_lines(self.field, lhs, ret_type)

    def elem_encode_stmt(self, expr: str) -> str:
        assert self.field.element_type is not None
        elem_f = FieldSpec(name=self.field.name, type=self.field.element_type, endian=self.field.endian)
        return self._scalar_encode_lines(elem_f, expr)

    def elem_decode_stmt(self, lhs: str, ret_type: str) -> str:
        assert self.field.element_type is not None
        elem_f = FieldSpec(name=self.field.name, type=self.field.element_type, endian=self.field.endian)
        return self._scalar_decode_lines(elem_f, lhs, ret_type)


def _make_bitfield_render_ctx(
    type_name: str,
    field_name: str,
    qualified_cpp_name: str,
    underlying_type: BitfieldUnderlyingType,
    bits: list[BitFieldMemberSpec],
    description: str,
    is_inline: bool,
) -> BitFieldRenderCtx:
    hex_digits = PRIMITIVE_INFO[underlying_type][0] * 2
    sorted_bits = sorted(bits, key=lambda m: m.bit_offset)
    member_ctxs: list[BitFieldMemberRenderCtx] = []
    for m in sorted_bits:
        max_v = (1 << m.bit_width) - 1
        shifted_mask = max_v << m.bit_offset
        hi_bit = m.bit_offset + m.bit_width - 1
        range_str = f"Bit {m.bit_offset}" if m.bit_width == 1 else f"Bit {hi_bit}..{m.bit_offset}"
        member_ctxs.append(
            BitFieldMemberRenderCtx(
                name=m.name,
                bit_offset=m.bit_offset,
                bit_width=m.bit_width,
                bit_range_str=range_str,
                mask_hex=f"0x{max_v:X}U",
                mask_doc_hex=f"0x{shifted_mask:0{hex_digits}X}",
                max_val=max_v,
                description=m.description,
            )
        )
    return BitFieldRenderCtx(
        name=type_name,
        field_name=field_name,
        qualified_cpp_name=qualified_cpp_name,
        underlying_type=underlying_type,
        cpp_underlying=PRIMITIVE_INFO[underlying_type][3],
        description=description,
        is_inline=is_inline,
        register_svg=_build_bit_register_svg(underlying_type, sorted_bits),
        fields=member_ctxs,
    )


def _build_bit_register_svg(
    underlying_type: BitfieldUnderlyingType,
    sorted_bits: list[BitFieldMemberSpec],
) -> str:
    """Builds a theme-aware inline SVG hardware-style bit register diagram (MSB on left, LSB on right)."""
    total_bits = PRIMITIVE_INFO[underlying_type][0] * 8
    hex_digits = PRIMITIVE_INFO[underlying_type][0] * 2
    row_bits = 8 if total_bits == 8 else 16
    num_rows = total_bits // row_bits
    cell_w = 88 if row_bits == 8 else 46
    pad_x = 12
    pad_y = 10
    hdr_h = 24
    body_h = 48
    row_gap = 18
    row_total_h = hdr_h + body_h
    svg_w = pad_x * 2 + cell_w * row_bits
    svg_h = pad_y * 2 + num_rows * row_total_h + (num_rows - 1) * row_gap

    # Fill gaps with synthetic unassigned entries for complete bit coverage
    full_segments: list[tuple[int, int, str, bool]] = []  # (offset, width, name, is_reserved)
    cur = 0
    for m in sorted_bits:
        if m.bit_offset > cur:
            full_segments.append((cur, m.bit_offset - cur, "unassigned", True))
        is_res = m.name.lower().startswith("reserved")
        full_segments.append((m.bit_offset, m.bit_width, m.name, is_res))
        cur = m.bit_offset + m.bit_width
    if cur < total_bits:
        full_segments.append((cur, total_bits - cur, "unassigned", True))

    parts: list[str] = [
        f'<div class="icd-bit-register" style="margin: 0.75rem 0 1rem 0; overflow-x: auto;">'
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {svg_w} {svg_h}" '
        f'width="{svg_w}" style="max-width: 100%; height: auto; display: block; '
        f'font-family: var(--md-code-font, ui-monospace, SFMono-Regular, Menlo, monospace);">'
    ]

    for row_idx in range(num_rows):
        # Top row shows highest bits (e.g. 31..16), bottom row shows lowest bits (15..0)
        row_low = (num_rows - 1 - row_idx) * row_bits
        row_high = row_low + row_bits - 1
        y0 = pad_y + row_idx * (row_total_h + row_gap)
        yb = y0 + hdr_h

        # Header background
        parts.append(
            f'<rect x="{pad_x}" y="{y0}" width="{cell_w * row_bits}" height="{hdr_h}" '
            f'fill="currentColor" fill-opacity="0.07" stroke="currentColor" stroke-opacity="0.35" stroke-width="1"/>'
        )

        # Individual bit index cells (MSB at left col=0 -> bit=row_high, LSB at right -> bit=row_low)
        for col in range(row_bits):
            bit_num = row_high - col
            cx = pad_x + col * cell_w
            if col > 0:
                parts.append(
                    f'<line x1="{cx}" y1="{y0}" x2="{cx}" y2="{y0 + hdr_h}" '
                    f'stroke="currentColor" stroke-opacity="0.2" stroke-width="1"/>'
                )
            bit_label = f"Bit {bit_num}" if row_bits == 8 else str(bit_num)
            parts.append(
                f'<text x="{cx + cell_w / 2:.1f}" y="{y0 + 16}" text-anchor="middle" '
                f'fill="currentColor" fill-opacity="0.8" font-size="11" font-weight="600">{bit_label}</text>'
            )

        # Slice segments intersecting [row_low, row_high], ordered from MSB to LSB
        row_segs: list[tuple[int, int, str, int, int, bool]] = []
        for seg_off, seg_w, seg_name, is_res in full_segments:
            seg_hi = seg_off + seg_w - 1
            inter_lo = max(seg_off, row_low)
            inter_hi = min(seg_hi, row_high)
            if inter_lo <= inter_hi:
                full_mask = ((1 << seg_w) - 1) << seg_off
                row_segs.append((inter_lo, inter_hi, seg_name, seg_w, full_mask, is_res))
        row_segs.sort(key=lambda item: item[1], reverse=True)

        for inter_lo, inter_hi, seg_name, orig_w, full_mask, is_res in row_segs:
            start_col = row_high - inter_hi
            span_cols = inter_hi - inter_lo + 1
            bx = pad_x + start_col * cell_w
            bw = span_cols * cell_w

            if is_res:
                fill_attr = 'fill="currentColor" fill-opacity="0.04"'
                text_opacity = "0.6"
            else:
                fill_attr = 'fill="#2563eb" fill-opacity="0.12"'
                text_opacity = "0.95"

            parts.append(
                f'<rect x="{bx}" y="{yb}" width="{bw}" height="{body_h}" '
                f'{fill_attr} stroke="currentColor" stroke-opacity="0.4" stroke-width="1"/>'
            )

            # Subtle dashed tick marks for multi-bit spans
            for sub_c in range(1, span_cols):
                tx = bx + sub_c * cell_w
                parts.append(
                    f'<line x1="{tx}" y1="{yb}" x2="{tx}" y2="{yb + 6}" '
                    f'stroke="currentColor" stroke-opacity="0.25" stroke-width="1"/>'
                )

            esc_name = html.escape(seg_name)
            font_sz = 11 if (bw < 80 and len(seg_name) > 8) else 12
            parts.append(
                f'<text x="{bx + bw / 2:.1f}" y="{yb + 22}" text-anchor="middle" '
                f'fill="currentColor" fill-opacity="{text_opacity}" font-size="{font_sz}" font-weight="600">'
                f"{esc_name}</text>"
            )

            sub_info = f"0x{full_mask:0{hex_digits}X} ({orig_w}b)"
            parts.append(
                f'<text x="{bx + bw / 2:.1f}" y="{yb + 39}" text-anchor="middle" '
                f'fill="currentColor" fill-opacity="0.65" font-size="10">{sub_info}</text>'
            )

    parts.append("</svg></div>")
    return "".join(parts)


def _build_doc_fields(
    spec: IcdSpec,
    owner_name: str,
    fields: list[FieldSpec],
) -> list[DocFieldRow]:
    rows: list[DocFieldRow] = []
    cur_offset: int | None = 0
    for f in fields:
        min_sz, max_sz = spec.field_min_max_size(f)
        if cur_offset is None:
            offset_str = "可変"
        elif min_sz == max_sz:
            offset_str = f"{cur_offset}" if min_sz == 1 else f"{cur_offset}..{cur_offset + min_sz - 1}"
            cur_offset += min_sz
        else:
            offset_str = f"{cur_offset}..({cur_offset}+{max_sz - 1})"
            cur_offset = None

        if f.type == "array":
            type_str = f"{f.element_type}[0..{f.max_length}] (先頭 {f.count_type} 件数)"
            endian_str = "-"
            range_str = f"最大 {f.max_length} 要素"
        elif f.type == "bitfield":
            nested_cpp = f"{owner_name}::{f.inline_type_name()}"
            type_str = f"bitfield ({f.underlying_type}) / `{nested_cpp}`"
            endian_str = "-" if min_sz == 1 else ("BE" if f.endian == "big" else "LE")
            range_str = "インライン展開表を参照"
        else:
            type_str = f.type
            sz = min_sz
            endian_str = "BE" if f.endian == "big" else "LE"
            if sz == 1 or f.type in spec.struct_map():
                endian_str = "-"
            if f.min is not None or f.max is not None:
                lo = str(f.min) if f.min is not None else "min"
                hi = str(f.max) if f.max is not None else "max"
                range_str = f"{lo} 〜 {hi}"
            elif f.type in spec.enum_map():
                range_str = f"Enum `{f.type}`"
            elif f.type in spec.bitfield_map():
                range_str = f"Bitfield `{f.type}`"
            else:
                range_str = "-"

        rows.append(
            DocFieldRow(
                offset_str=offset_str,
                name=f.name,
                type_str=type_str,
                endian_str=endian_str,
                range_str=range_str,
                description=f.description,
            )
        )
    return rows


def _fmt_bit_block(start_bit: int, width_bits: int, label: str) -> str:
    if width_bits == 1:
        return f'{start_bit}: "{label}"'
    return f'{start_bit}-{start_bit + width_bits - 1}: "{label}"'


def _append_scalar_packet_blocks(
    spec: IcdSpec,
    prefix: str,
    f: FieldSpec,
    cur_bit: int,
    lines: list[str],
) -> int:
    label_name = f"{prefix}{f.name}"
    if f.type in spec.struct_map():
        st = spec.struct_map()[f.type]
        for sf in st.fields:
            cur_bit = _append_scalar_packet_blocks(spec, f"{label_name}.", sf, cur_bit, lines)
        return cur_bit

    sz_bytes = spec._field_max_size(f)
    width_bits = sz_bytes * 8
    if f.type == "bitfield":
        assert f.underlying_type is not None
        end_tag = f" {f.endian.upper()}" if sz_bytes > 1 else ""
        type_desc = f"bitfield:{f.underlying_type}{end_tag}"
    elif f.type in PRIMITIVE_INFO and sz_bytes > 1:
        end_tag = "BE" if f.endian == "big" else "LE"
        type_desc = f"{f.type} {end_tag}"
    else:
        type_desc = f.type
    lines.append(_fmt_bit_block(cur_bit, width_bits, f"{label_name} ({type_desc})"))
    return cur_bit + width_bits


def _build_struct_packet_diagram(spec: IcdSpec, st: StructSpec) -> str:
    total_sz = spec._type_max_size(st.name)
    lines: list[str] = [
        "---",
        f'title: "{st.name} Struct ({total_sz} Bytes / {total_sz * 8} bits)"',
        "---",
        "packet-beta",
    ]
    cur_bit = 0
    for f in st.fields:
        cur_bit = _append_scalar_packet_blocks(spec, "", f, cur_bit, lines)
    return "\n".join(lines)


def _build_message_packet_diagram(spec: IcdSpec, msg: MessageSpec) -> str:
    min_sz, max_sz = spec.message_min_max_size(msg)
    len_label = f"{min_sz}" if min_sz == max_sz else f"{min_sz}..{max_sz}"
    frame_label = (
        f"{min_sz + 10} Bytes" if min_sz == max_sz else f"{min_sz + 10}..{max_sz + 10} Bytes"
    )
    lines: list[str] = [
        "---",
        f'title: "{msg.name} Frame (msg_id=0x{msg.msg_id:02X}, {msg.channel}, {frame_label})"',
        "---",
        "packet-beta",
        f'0-15: "sync = 0x{spec.protocol.sync_word:04X} (2B BE)"',
        f'16-23: "version = {spec.protocol.version} (1B)"',
        f'24-31: "msg_id = 0x{msg.msg_id:02X} (1B)"',
        '32-47: "seq_num (uint16 BE)"',
        f'48-63: "payload_len = {len_label} (uint16 BE)"',
    ]
    cur_bit = 64
    for f in msg.fields:
        if f.type == "array":
            assert f.element_type is not None
            assert f.max_length is not None
            lines.append(_fmt_bit_block(cur_bit, 8, f"{f.name}_count (0..{f.max_length})"))
            cur_bit += 8
            elem_max_bytes = spec._type_max_size(f.element_type) * f.max_length
            lines.append(
                _fmt_bit_block(
                    cur_bit,
                    32,
                    f"{f.name}[0..count-1] ({f.element_type}, 0..{elem_max_bytes}B variable)",
                )
            )
            cur_bit += 32
        else:
            cur_bit = _append_scalar_packet_blocks(spec, "", f, cur_bit, lines)

    lines.append(_fmt_bit_block(cur_bit, 16, "crc16 (CRC-16-CCITT BE)"))
    return "\n".join(lines)


def _collect_bitfields_for_fields(
    spec: IcdSpec,
    owner_name: str,
    fields: list[FieldSpec],
) -> tuple[list[BitFieldRenderCtx], list[BitFieldRenderCtx]]:
    """Returns (inline_only_bitfields, all_expanded_bitfields_in_message)."""
    inline_bfs: list[BitFieldRenderCtx] = []
    expanded_bfs: list[BitFieldRenderCtx] = []

    for f in fields:
        resolved = spec.resolve_bitfield(f)
        if resolved is not None:
            tname, utype, bits, desc, is_inline = resolved
            qual_cpp = f"{owner_name}::{tname}" if is_inline else tname
            ctx = _make_bitfield_render_ctx(
                type_name=tname,
                field_name=f.name,
                qualified_cpp_name=qual_cpp,
                underlying_type=utype,
                bits=bits,
                description=desc,
                is_inline=is_inline,
            )
            expanded_bfs.append(ctx)
            if is_inline:
                inline_bfs.append(ctx)
        elif f.type in spec.struct_map():
            st = spec.struct_map()[f.type]
            _, sub_expanded = _collect_bitfields_for_fields(spec, st.name, st.fields)
            for sub_ctx in sub_expanded:
                expanded_bfs.append(
                    BitFieldRenderCtx(
                        name=sub_ctx.name,
                        field_name=f"{f.name}.{sub_ctx.field_name}",
                        qualified_cpp_name=sub_ctx.qualified_cpp_name,
                        underlying_type=sub_ctx.underlying_type,
                        cpp_underlying=sub_ctx.cpp_underlying,
                        description=sub_ctx.description,
                        is_inline=sub_ctx.is_inline,
                        register_svg=sub_ctx.register_svg,
                        fields=sub_ctx.fields,
                    )
                )
        elif f.type == "array" and f.element_type in spec.struct_map():
            st = spec.struct_map()[f.element_type]
            _, sub_expanded = _collect_bitfields_for_fields(spec, st.name, st.fields)
            for sub_ctx in sub_expanded:
                expanded_bfs.append(
                    BitFieldRenderCtx(
                        name=sub_ctx.name,
                        field_name=f"{f.name}[i].{sub_ctx.field_name}",
                        qualified_cpp_name=sub_ctx.qualified_cpp_name,
                        underlying_type=sub_ctx.underlying_type,
                        cpp_underlying=sub_ctx.cpp_underlying,
                        description=sub_ctx.description,
                        is_inline=sub_ctx.is_inline,
                        register_svg=sub_ctx.register_svg,
                        fields=sub_ctx.fields,
                    )
                )

    return inline_bfs, expanded_bfs


def _build_lua_context(spec: IcdSpec) -> tuple[list[LuaProtoFieldDef], dict[str, str]]:
    prefix = spec.protocol.dissector_name
    proto_fields: list[LuaProtoFieldDef] = []
    seen_vars: set[str] = set()

    def register_pf(var_name: str, decl: str) -> None:
        if var_name not in seen_vars:
            seen_vars.add(var_name)
            proto_fields.append(LuaProtoFieldDef(var_name=var_name, decl=decl))

    # Register top-level shared bitfield sub-fields
    for bf in spec.bitfields:
        ctor = LUA_FIELD_CTOR[bf.underlying_type]
        for member in bf.bits:
            mask = ((1 << member.bit_width) - 1) << member.bit_offset
            var = f"pf_bf_{bf.name}_{member.name}".lower()
            abbr = f"{prefix}.{bf.name.lower()}.{member.name}"
            decl = f'ProtoField.{ctor}("{abbr}", "{member.name}", base.DEC, nil, 0x{mask:X})'
            register_pf(var, decl)

    def gen_scalar_dissect(
        scope_prefix: str,
        field_obj: FieldSpec,
        tree_var: str,
        indent: str,
    ) -> str:
        f_name = field_obj.name
        type_name = field_obj.type
        endian = field_obj.endian
        add_fn = "add" if endian == "big" else "add_le"
        var = f"pf_{scope_prefix}_{f_name}".lower()
        abbr = f"{prefix}.{scope_prefix}.{f_name}".lower()

        if type_name in PRIMITIVE_INFO:
            sz = PRIMITIVE_INFO[type_name][0]
            ctor = LUA_FIELD_CTOR[type_name]
            register_pf(var, f'ProtoField.{ctor}("{abbr}", "{f_name}", base.DEC)')
            return f"{indent}{tree_var}:{add_fn}({var}, tvbuf(cur, {sz}))\n{indent}cur = cur + {sz}"

        if type_name in spec.enum_map():
            en = spec.enum_map()[type_name]
            sz = PRIMITIVE_INFO[en.underlying_type][0]
            ctor = LUA_FIELD_CTOR[en.underlying_type]
            register_pf(
                var,
                f'ProtoField.{ctor}("{abbr}", "{f_name}", base.DEC, ENUM_{en.name.upper()})',
            )
            return f"{indent}{tree_var}:{add_fn}({var}, tvbuf(cur, {sz}))\n{indent}cur = cur + {sz}"

        bf_resolved = spec.resolve_bitfield(field_obj)
        if bf_resolved is not None:
            tname, utype, bits, _, is_inline = bf_resolved
            sz = PRIMITIVE_INFO[utype][0]
            ctor = LUA_FIELD_CTOR[utype]
            register_pf(var, f'ProtoField.{ctor}("{abbr}", "{f_name}", base.HEX)')
            lines = [f"{indent}local bf_tree = {tree_var}:{add_fn}({var}, tvbuf(cur, {sz}))"]
            for member in bits:
                if is_inline:
                    mask = ((1 << member.bit_width) - 1) << member.bit_offset
                    m_var = f"pf_ibf_{scope_prefix}_{f_name}_{member.name}".lower()
                    m_abbr = f"{abbr}.{member.name}".lower()
                    register_pf(
                        m_var,
                        f'ProtoField.{ctor}("{m_abbr}", "{member.name}", base.DEC, nil, 0x{mask:X})',
                    )
                else:
                    m_var = f"pf_bf_{tname}_{member.name}".lower()
                lines.append(f"{indent}bf_tree:{add_fn}({m_var}, tvbuf(cur, {sz}))")
            lines.append(f"{indent}cur = cur + {sz}")
            return "\n".join(lines)

        if type_name in spec.struct_map():
            st = spec.struct_map()[type_name]
            sz = spec._type_max_size(type_name)
            lines = [
                f'{indent}local st_tree = {tree_var}:add(proto, tvbuf(cur, {sz}), "{f_name} ({st.name})")'
            ]
            for sf in st.fields:
                lines.append(
                    gen_scalar_dissect(
                        f"{scope_prefix}_{f_name}",
                        sf,
                        "st_tree",
                        indent,
                    )
                )
            return "\n".join(lines)

        raise ValueError(f"Unsupported Lua dissect type: {type_name}")

    msg_bodies: dict[str, str] = {}
    for msg in spec.messages:
        scope = msg.name.lower()
        body_lines: list[str] = []
        for f in msg.fields:
            if f.type == "array":
                assert f.element_type is not None
                cnt_var = f"pf_{scope}_{f.name}_count".lower()
                cnt_abbr = f"{prefix}.{scope}.{f.name}_count".lower()
                register_pf(cnt_var, f'ProtoField.uint8("{cnt_abbr}", "{f.name}_count", base.DEC)')
                body_lines.append(f"        local cnt_{f.name} = tvbuf(cur, 1):uint()")
                body_lines.append(f"        p_tree:add({cnt_var}, tvbuf(cur, 1))")
                body_lines.append("        cur = cur + 1")
                body_lines.append(f"        for idx = 1, cnt_{f.name} do")
                elem_field = FieldSpec(name=f.name, type=f.element_type, endian=f.endian)
                body_lines.append(
                    gen_scalar_dissect(
                        scope,
                        elem_field,
                        "p_tree",
                        "            ",
                    )
                )
                body_lines.append("        end")
            else:
                body_lines.append(gen_scalar_dissect(scope, f, "p_tree", "        "))
        msg_bodies[msg.name] = "\n".join(body_lines)

    return proto_fields, msg_bodies


def generate_all(
    spec: IcdSpec,
    cpp_out: Path,
    doc_out: Path,
    lua_out: Path,
) -> None:
    templates_dir = Path(__file__).parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(templates_dir)),
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )

    enums_ctx = [
        EnumRenderCtx(
            name=e.name,
            underlying_type=e.underlying_type,
            cpp_underlying=PRIMITIVE_INFO[e.underlying_type][3],
            description=e.description,
            values=list(e.values),
        )
        for e in spec.enums
    ]

    bitfields_ctx = [
        _make_bitfield_render_ctx(
            type_name=b.name,
            field_name=b.name,
            qualified_cpp_name=b.name,
            underlying_type=b.underlying_type,
            bits=b.bits,
            description=b.description,
            is_inline=False,
        )
        for b in spec.bitfields
    ]

    structs_ctx = []
    for st in spec.structs:
        st_inline_bfs, _ = _collect_bitfields_for_fields(spec, st.name, st.fields)
        structs_ctx.append(
            StructRenderCtx(
                name=st.name,
                description=st.description,
                packet_diagram=_build_struct_packet_diagram(spec, st),
                inline_bitfields=st_inline_bfs,
                fields=[CppFieldContext(spec, f) for f in st.fields],
                doc_fields=_build_doc_fields(spec, st.name, st.fields),
            )
        )

    lua_proto_fields, lua_msg_bodies = _build_lua_context(spec)

    messages_ctx = []
    for msg in spec.messages:
        min_sz, max_sz = spec.message_min_max_size(msg)
        size_str = f"{min_sz} B (固定)" if min_sz == max_sz else f"{min_sz} 〜 {max_sz} B (可変)"
        frame_size_str = (
            f"{min_sz + 10} B (固定)"
            if min_sz == max_sz
            else f"{min_sz + 10} 〜 {max_sz + 10} B (可変)"
        )
        msg_inline_bfs, msg_expanded_bfs = _collect_bitfields_for_fields(
            spec, msg.name, msg.fields
        )
        messages_ctx.append(
            MessageRenderCtx(
                name=msg.name,
                msg_id=msg.msg_id,
                channel=msg.channel,
                direction=msg.direction,
                description=msg.description,
                size_str=size_str,
                frame_size_str=frame_size_str,
                packet_diagram=_build_message_packet_diagram(spec, msg),
                inline_bitfields=msg_inline_bfs,
                expanded_bitfields=msg_expanded_bfs,
                fields=[CppFieldContext(spec, f) for f in msg.fields],
                doc_fields=_build_doc_fields(spec, msg.name, msg.fields),
                lua_dissect_body=lua_msg_bodies[msg.name],
            )
        )

    common_ctx = {
        "spec": spec,
        "enums": enums_ctx,
        "bitfields": bitfields_ctx,
        "structs": structs_ctx,
        "messages": messages_ctx,
        "lua_proto_fields": lua_proto_fields,
    }

    for target_path, tmpl_name in [
        (cpp_out, "messages.hpp.j2"),
        (doc_out, "icd_spec.md.j2"),
        (lua_out, "dissector.lua.j2"),
    ]:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        rendered = env.get_template(tmpl_name).render(**common_ctx)
        target_path.write_text(rendered, encoding="utf-8")
