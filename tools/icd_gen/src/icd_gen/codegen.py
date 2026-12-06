from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from icd_gen.schema import (
    PRIMITIVE_INFO,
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
        return f"(-2147483647 - 1)" if val == -(1 << 31) else f"{val}"
    return f"static_cast<{PRIMITIVE_INFO[prim_type][3]}>({val})"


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
        self, type_name: str, endian: str, min_v: int | None, max_v: int | None, expr: str
    ) -> str:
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
        elif type_name in self.spec.enum_map():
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
        elif type_name in self.spec.bitfield_map():
            bf = self.spec.bitfield_map()[type_name]
            w_fn, _ = READER_WRITER_FN[(bf.underlying_type, endian)]
            lines.append(
                f"    if (auto r = writer.{w_fn}(({expr}).raw); r.is_err()) {{\n"
                f"        return r;\n"
                f"    }}"
            )
        elif type_name in self.spec.struct_map():
            lines.append(
                f"    if (auto r = encode_{type_name}({expr}, writer); r.is_err()) {{\n"
                f"        return r;\n"
                f"    }}"
            )
        return "\n".join(lines)

    def _scalar_decode_lines(
        self,
        type_name: str,
        endian: str,
        min_v: int | None,
        max_v: int | None,
        lhs: str,
        ret_type: str,
    ) -> str:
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
        if type_name in self.spec.bitfield_map():
            bf = self.spec.bitfield_map()[type_name]
            _, r_fn = READER_WRITER_FN[(bf.underlying_type, endian)]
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
        return self._scalar_encode_lines(
            self.field.type, self.field.endian, self.field.min, self.field.max, expr
        )

    def decode_stmt(self, lhs: str, ret_type: str) -> str:
        return self._scalar_decode_lines(
            self.field.type, self.field.endian, self.field.min, self.field.max, lhs, ret_type
        )

    def elem_encode_stmt(self, expr: str) -> str:
        assert self.field.element_type is not None
        return self._scalar_encode_lines(
            self.field.element_type, self.field.endian, None, None, expr
        )

    def elem_decode_stmt(self, lhs: str, ret_type: str) -> str:
        assert self.field.element_type is not None
        return self._scalar_decode_lines(
            self.field.element_type, self.field.endian, None, None, lhs, ret_type
        )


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
class BitFieldMemberRenderCtx:
    name: str
    bit_offset: int
    bit_width: int
    description: str
    max_val: int
    mask_hex: str


@dataclass
class BitFieldRenderCtx:
    name: str
    underlying_type: str
    cpp_underlying: str
    description: str
    fields: list[BitFieldMemberRenderCtx]


@dataclass
class StructRenderCtx:
    name: str
    description: str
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
    fields: list[CppFieldContext]
    doc_fields: list[DocFieldRow]
    lua_dissect_body: str


def _build_doc_fields(spec: IcdSpec, fields: list[FieldSpec]) -> list[DocFieldRow]:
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


def _build_lua_context(spec: IcdSpec) -> tuple[list[LuaProtoFieldDef], dict[str, str]]:
    prefix = spec.protocol.dissector_name
    proto_fields: list[LuaProtoFieldDef] = []
    seen_vars: set[str] = set()

    def register_pf(var_name: str, decl: str) -> None:
        if var_name not in seen_vars:
            seen_vars.add(var_name)
            proto_fields.append(LuaProtoFieldDef(var_name=var_name, decl=decl))

    # Register bitfield sub-fields once per bitfield type
    for bf in spec.bitfields:
        ctor = LUA_FIELD_CTOR[bf.underlying_type]
        for member in bf.fields:
            mask = ((1 << member.bit_width) - 1) << member.bit_offset
            var = f"pf_bf_{bf.name}_{member.name}".lower()
            abbr = f"{prefix}.{bf.name.lower()}.{member.name}"
            decl = f'ProtoField.{ctor}("{abbr}", "{member.name}", base.DEC, nil, 0x{mask:X})'
            register_pf(var, decl)

    def gen_scalar_dissect(
        scope_prefix: str,
        f_name: str,
        type_name: str,
        endian: str,
        tree_var: str,
        indent: str,
    ) -> str:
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

        if type_name in spec.bitfield_map():
            bf = spec.bitfield_map()[type_name]
            sz = PRIMITIVE_INFO[bf.underlying_type][0]
            ctor = LUA_FIELD_CTOR[bf.underlying_type]
            register_pf(var, f'ProtoField.{ctor}("{abbr}", "{f_name}", base.HEX)')
            lines = [f"{indent}local bf_tree = {tree_var}:{add_fn}({var}, tvbuf(cur, {sz}))"]
            for member in bf.fields:
                m_var = f"pf_bf_{bf.name}_{member.name}".lower()
                lines.append(f"{indent}bf_tree:{add_fn}({m_var}, tvbuf(cur, {sz}))")
            lines.append(f"{indent}cur = cur + {sz}")
            return "\n".join(lines)

        if type_name in spec.struct_map():
            st = spec.struct_map()[type_name]
            sz = spec._type_max_size(type_name)
            lines = [f'{indent}local st_tree = {tree_var}:add(proto, tvbuf(cur, {sz}), "{f_name} ({st.name})")']
            for sf in st.fields:
                lines.append(
                    gen_scalar_dissect(
                        f"{scope_prefix}_{f_name}",
                        sf.name,
                        sf.type,
                        sf.endian,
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
                body_lines.append(
                    gen_scalar_dissect(
                        scope,
                        f.name,
                        f.element_type,
                        f.endian,
                        "p_tree",
                        "            ",
                    )
                )
                body_lines.append("        end")
            else:
                body_lines.append(
                    gen_scalar_dissect(scope, f.name, f.type, f.endian, "p_tree", "        ")
                )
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
        BitFieldRenderCtx(
            name=b.name,
            underlying_type=b.underlying_type,
            cpp_underlying=PRIMITIVE_INFO[b.underlying_type][3],
            description=b.description,
            fields=[
                BitFieldMemberRenderCtx(
                    name=m.name,
                    bit_offset=m.bit_offset,
                    bit_width=m.bit_width,
                    description=m.description,
                    max_val=(1 << m.bit_width) - 1,
                    mask_hex=f"0x{(1 << m.bit_width) - 1:X}U",
                )
                for m in b.fields
            ],
        )
        for b in spec.bitfields
    ]

    structs_ctx = [
        StructRenderCtx(
            name=st.name,
            description=st.description,
            fields=[CppFieldContext(spec, f) for f in st.fields],
            doc_fields=_build_doc_fields(spec, st.fields),
        )
        for st in spec.structs
    ]

    lua_proto_fields, lua_msg_bodies = _build_lua_context(spec)

    messages_ctx = []
    for msg in spec.messages:
        min_sz, max_sz = spec.message_min_max_size(msg)
        size_str = f"{min_sz} B (固定)" if min_sz == max_sz else f"{min_sz} 〜 {max_sz} B (可変)"
        messages_ctx.append(
            MessageRenderCtx(
                name=msg.name,
                msg_id=msg.msg_id,
                channel=msg.channel,
                direction=msg.direction,
                description=msg.description,
                size_str=size_str,
                fields=[CppFieldContext(spec, f) for f in msg.fields],
                doc_fields=_build_doc_fields(spec, msg.fields),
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
