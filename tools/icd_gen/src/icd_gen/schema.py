from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, model_validator

PrimitiveType = Literal[
    "uint8",
    "int8",
    "uint16",
    "int16",
    "uint32",
    "int32",
    "uint64",
    "int64",
]

BitfieldUnderlyingType = Literal["uint8", "uint16", "uint32"]

PRIMITIVE_INFO: dict[str, tuple[int, int, int, str]] = {
    # type_name: (byte_size, min_val, max_val, cpp_type)
    "uint8": (1, 0, (1 << 8) - 1, "uint8_t"),
    "int8": (1, -(1 << 7), (1 << 7) - 1, "int8_t"),
    "uint16": (2, 0, (1 << 16) - 1, "uint16_t"),
    "int16": (2, -(1 << 15), (1 << 15) - 1, "int16_t"),
    "uint32": (4, 0, (1 << 32) - 1, "uint32_t"),
    "int32": (4, -(1 << 31), (1 << 31) - 1, "int32_t"),
    "uint64": (8, 0, (1 << 64) - 1, "uint64_t"),
    "int64": (8, -(1 << 63), (1 << 63) - 1, "int64_t"),
}

UNSIGNED_TYPES = {"uint8", "uint16", "uint32", "uint64"}
RESERVED_TYPE_KEYWORDS = {"array", "bitfield"}


def snake_to_pascal(name: str) -> str:
    parts = [p for p in name.split("_") if p]
    if not parts:
        return name
    return "".join(p[:1].upper() + p[1:] for p in parts)


class ProtocolMeta(BaseModel):
    name: str
    namespace: str
    dissector_name: str
    sync_word: int = Field(ge=0, le=0xFFFF)
    version: int = Field(ge=1, le=255)
    max_payload_size: int = Field(ge=1, le=65535)
    default_tcp_port: int = Field(ge=1, le=65535)
    default_udp_port: int = Field(ge=1, le=65535)
    crc: Literal["CRC16_CCITT"]


class EnumValueSpec(BaseModel):
    name: str
    value: int
    description: str = ""


class EnumSpec(BaseModel):
    name: str
    underlying_type: Literal["uint8", "uint16"]
    description: str = ""
    values: list[EnumValueSpec]

    @model_validator(mode="after")
    def validate_values(self) -> EnumSpec:
        if not self.values:
            raise ValueError(f"Enum {self.name} must define at least one value")
        _, min_v, max_v, _ = PRIMITIVE_INFO[self.underlying_type]
        seen_names: set[str] = set()
        seen_vals: set[int] = set()
        for item in self.values:
            if item.name in seen_names:
                raise ValueError(f"Duplicate enum member name {item.name} in {self.name}")
            if item.value in seen_vals:
                raise ValueError(f"Duplicate enum member value {item.value} in {self.name}")
            if not (min_v <= item.value <= max_v):
                raise ValueError(
                    f"Enum value {item.value} out of range for {self.underlying_type}"
                )
            seen_names.add(item.name)
            seen_vals.add(item.value)
        return self


class BitFieldMemberSpec(BaseModel):
    name: str
    bit_offset: int = Field(ge=0)
    bit_width: int = Field(ge=1)
    description: str = ""


def validate_bitfield_members(
    owner_name: str,
    underlying_type: BitfieldUnderlyingType,
    members: list[BitFieldMemberSpec],
) -> None:
    if not members:
        raise ValueError(f"Bitfield '{owner_name}' must define at least one bit member")
    total_bits = PRIMITIVE_INFO[underlying_type][0] * 8
    occupied: set[int] = set()
    seen_names: set[str] = set()
    for f in members:
        if f.name in seen_names:
            raise ValueError(f"Duplicate bitfield member '{f.name}' in {owner_name}")
        seen_names.add(f.name)
        if f.bit_offset + f.bit_width > total_bits:
            raise ValueError(
                f"Bitfield member {owner_name}.{f.name} exceeds {total_bits} bits"
            )
        bit_range = set(range(f.bit_offset, f.bit_offset + f.bit_width))
        overlap = occupied & bit_range
        if overlap:
            raise ValueError(
                f"Bitfield member {owner_name}.{f.name} overlaps at bits {sorted(overlap)}"
            )
        occupied |= bit_range


class BitFieldSpec(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str
    underlying_type: BitfieldUnderlyingType
    description: str = ""
    bits: list[BitFieldMemberSpec] = Field(validation_alias=AliasChoices("bits", "fields"))

    @property
    def fields(self) -> list[BitFieldMemberSpec]:
        return self.bits

    @model_validator(mode="after")
    def validate_bits(self) -> BitFieldSpec:
        validate_bitfield_members(self.name, self.underlying_type, self.bits)
        return self


class FieldSpec(BaseModel):
    name: str
    type: str
    endian: Literal["big", "little"] = "big"
    min: int | None = None
    max: int | None = None
    # Array-specific attributes (type == "array")
    element_type: str | None = None
    count_type: Literal["uint8"] | None = None
    max_length: int | None = None
    # Inline bitfield attributes (type == "bitfield")
    underlying_type: BitfieldUnderlyingType | None = None
    bits: list[BitFieldMemberSpec] | None = None
    description: str = ""

    def inline_type_name(self) -> str:
        return snake_to_pascal(self.name)

    @model_validator(mode="after")
    def validate_field_shape(self) -> FieldSpec:
        if self.type == "array":
            if not self.element_type or not self.count_type or self.max_length is None:
                raise ValueError(
                    f"Array field '{self.name}' requires element_type, count_type, and max_length"
                )
            if not (1 <= self.max_length <= 255):
                raise ValueError(f"Array field '{self.name}' max_length must be in 1..255")
            if self.underlying_type is not None or self.bits is not None:
                raise ValueError(
                    f"Array field '{self.name}' cannot specify inline bitfield attributes"
                )
        elif self.type == "bitfield":
            if self.underlying_type is None or self.bits is None:
                raise ValueError(
                    f"Inline bitfield '{self.name}' requires underlying_type and bits"
                )
            if self.element_type is not None or self.max_length is not None:
                raise ValueError(
                    f"Inline bitfield '{self.name}' cannot specify array attributes"
                )
            if self.min is not None or self.max is not None:
                raise ValueError(
                    f"Inline bitfield '{self.name}' cannot specify min/max constraints"
                )
            validate_bitfield_members(self.name, self.underlying_type, self.bits)
        else:
            if self.element_type is not None or self.max_length is not None:
                raise ValueError(
                    f"Non-array field '{self.name}' cannot specify element_type or max_length"
                )
            if self.underlying_type is not None or self.bits is not None:
                raise ValueError(
                    f"Non-bitfield field '{self.name}' cannot specify underlying_type or bits"
                )

        if self.min is not None and self.max is not None and self.min > self.max:
            raise ValueError(f"Field '{self.name}' has min ({self.min}) > max ({self.max})")
        return self


class StructSpec(BaseModel):
    name: str
    description: str = ""
    fields: list[FieldSpec]


class MessageSpec(BaseModel):
    name: str
    msg_id: int = Field(ge=1, le=255)
    channel: Literal["TCP", "UDP"]
    direction: Literal["ControllerToDevice", "DeviceToController", "Bidirectional"]
    description: str = ""
    fields: list[FieldSpec]


class IcdSpec(BaseModel):
    protocol: ProtocolMeta
    enums: list[EnumSpec] = Field(default_factory=list)
    bitfields: list[BitFieldSpec] = Field(default_factory=list)
    structs: list[StructSpec] = Field(default_factory=list)
    messages: list[MessageSpec]

    def enum_map(self) -> dict[str, EnumSpec]:
        return {e.name: e for e in self.enums}

    def bitfield_map(self) -> dict[str, BitFieldSpec]:
        return {b.name: b for b in self.bitfields}

    def struct_map(self) -> dict[str, StructSpec]:
        return {s.name: s for s in self.structs}

    def resolve_bitfield(
        self, field: FieldSpec
    ) -> tuple[str, BitfieldUnderlyingType, list[BitFieldMemberSpec], str, bool] | None:
        """Returns (type_name, underlying_type, bits, description, is_inline) if field is a bitfield."""
        if field.type == "bitfield":
            assert field.underlying_type is not None
            assert field.bits is not None
            return (
                field.inline_type_name(),
                field.underlying_type,
                field.bits,
                field.description,
                True,
            )
        bfs = self.bitfield_map()
        if field.type in bfs:
            bf = bfs[field.type]
            return (bf.name, bf.underlying_type, bf.bits, bf.description or field.description, False)
        return None

    def _type_max_size(self, type_name: str) -> int:
        if type_name in PRIMITIVE_INFO:
            return PRIMITIVE_INFO[type_name][0]
        enums = self.enum_map()
        if type_name in enums:
            return PRIMITIVE_INFO[enums[type_name].underlying_type][0]
        bfs = self.bitfield_map()
        if type_name in bfs:
            return PRIMITIVE_INFO[bfs[type_name].underlying_type][0]
        structs = self.struct_map()
        if type_name in structs:
            return sum(self._field_max_size(f) for f in structs[type_name].fields)
        raise ValueError(f"Unknown type reference '{type_name}'")

    def _field_max_size(self, field: FieldSpec) -> int:
        if field.type == "array":
            assert field.element_type is not None
            assert field.count_type is not None
            assert field.max_length is not None
            count_sz = PRIMITIVE_INFO[field.count_type][0]
            elem_sz = self._type_max_size(field.element_type)
            return count_sz + elem_sz * field.max_length
        if field.type == "bitfield":
            assert field.underlying_type is not None
            return PRIMITIVE_INFO[field.underlying_type][0]
        return self._type_max_size(field.type)

    def field_min_max_size(self, field: FieldSpec) -> tuple[int, int]:
        if field.type == "array":
            assert field.element_type is not None
            assert field.count_type is not None
            assert field.max_length is not None
            count_sz = PRIMITIVE_INFO[field.count_type][0]
            elem_sz = self._type_max_size(field.element_type)
            return count_sz, count_sz + elem_sz * field.max_length
        sz = self._field_max_size(field)
        return sz, sz

    def message_min_max_size(self, msg: MessageSpec) -> tuple[int, int]:
        min_s = 0
        max_s = 0
        for f in msg.fields:
            f_min, f_max = self.field_min_max_size(f)
            min_s += f_min
            max_s += f_max
        return min_s, max_s

    @model_validator(mode="after")
    def validate_cross_references(self) -> IcdSpec:
        all_type_names: set[str] = set(PRIMITIVE_INFO.keys()) | RESERVED_TYPE_KEYWORDS
        for group_name, items in [
            ("enum", self.enums),
            ("bitfield", self.bitfields),
            ("struct", self.structs),
        ]:
            for item in items:
                if item.name in all_type_names:
                    raise ValueError(f"Duplicate or reserved type name '{item.name}' in {group_name}")
                all_type_names.add(item.name)

        referenced_types = all_type_names - RESERVED_TYPE_KEYWORDS

        for st in self.structs:
            seen_f: set[str] = set()
            seen_inline_types: set[str] = set()
            for f in st.fields:
                if f.name in seen_f:
                    raise ValueError(f"Duplicate field '{f.name}' in struct '{st.name}'")
                seen_f.add(f.name)
                if f.type == "array":
                    raise ValueError(f"Struct '{st.name}' cannot contain array field '{f.name}'")
                if f.type == "bitfield":
                    tname = f.inline_type_name()
                    if tname in seen_inline_types or tname == st.name:
                        raise ValueError(
                            f"Inline bitfield type name '{tname}' collides inside struct '{st.name}'"
                        )
                    seen_inline_types.add(tname)
                else:
                    self._validate_scalar_field(f, f"struct {st.name}")

        seen_msg_ids: set[int] = set()
        seen_msg_names: set[str] = set()
        for msg in self.messages:
            if msg.name in all_type_names or msg.name in seen_msg_names:
                raise ValueError(f"Duplicate or colliding message name '{msg.name}'")
            if msg.msg_id in seen_msg_ids:
                raise ValueError(f"Duplicate msg_id 0x{msg.msg_id:02X} in '{msg.name}'")
            seen_msg_names.add(msg.name)
            seen_msg_ids.add(msg.msg_id)

            seen_f = set()
            seen_inline_types = set()
            for f in msg.fields:
                if f.name in seen_f:
                    raise ValueError(f"Duplicate field '{f.name}' in message '{msg.name}'")
                seen_f.add(f.name)
                if f.type == "array":
                    assert f.element_type is not None
                    if f.element_type not in referenced_types:
                        raise ValueError(
                            f"Unknown array element_type '{f.element_type}' in {msg.name}.{f.name}"
                        )
                elif f.type == "bitfield":
                    tname = f.inline_type_name()
                    if tname in seen_inline_types or tname == msg.name:
                        raise ValueError(
                            f"Inline bitfield type name '{tname}' collides inside message '{msg.name}'"
                        )
                    seen_inline_types.add(tname)
                else:
                    self._validate_scalar_field(f, f"message {msg.name}")

            _, max_sz = self.message_min_max_size(msg)
            if max_sz > self.protocol.max_payload_size:
                raise ValueError(
                    f"Message '{msg.name}' max payload ({max_sz} B) exceeds "
                    f"protocol max_payload_size ({self.protocol.max_payload_size} B)"
                )
        return self

    def _validate_scalar_field(self, f: FieldSpec, owner: str) -> None:
        if f.type in PRIMITIVE_INFO:
            _, t_min, t_max, _ = PRIMITIVE_INFO[f.type]
            if f.min is not None and not (t_min <= f.min <= t_max):
                raise ValueError(f"{owner}.{f.name}: min {f.min} outside {f.type} bounds")
            if f.max is not None and not (t_min <= f.max <= t_max):
                raise ValueError(f"{owner}.{f.name}: max {f.max} outside {f.type} bounds")
        elif (
            f.type in self.enum_map()
            or f.type in self.bitfield_map()
            or f.type in self.struct_map()
        ):
            if f.min is not None or f.max is not None:
                raise ValueError(
                    f"{owner}.{f.name}: min/max constraints only valid on primitive fields"
                )
        else:
            raise ValueError(f"{owner}.{f.name}: unknown type '{f.type}'")


def load_icd(path: str | Path) -> IcdSpec:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return IcdSpec.model_validate(raw)
