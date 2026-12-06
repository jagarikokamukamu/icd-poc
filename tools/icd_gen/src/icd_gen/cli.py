from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from icd_gen.codegen import generate_all
from icd_gen.ref_codec import ReferenceCodec, build_golden_vectors
from icd_gen.schema import load_icd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="icd-gen", description="ICD schema validator and codegen")
    sub = parser.add_subparsers(dest="cmd", required=True)

    gen_p = sub.add_parser("generate", help="Generate C++20 header, Markdown spec, and Lua dissector")
    gen_p.add_argument("--icd", required=True, type=Path)
    gen_p.add_argument("--cpp-out", required=True, type=Path)
    gen_p.add_argument("--doc-out", required=True, type=Path)
    gen_p.add_argument("--lua-out", required=True, type=Path)

    vec_p = sub.add_parser("golden-vectors", help="Emit golden test vectors as JSON or TSV")
    vec_p.add_argument("--icd", required=True, type=Path)
    vec_p.add_argument("--tsv", action="store_true", help="Output tab-separated msg_name, seq_num, hex")

    ver_p = sub.add_parser("verify-hex", help="Decode a hex frame with reference Python codec")
    ver_p.add_argument("--icd", required=True, type=Path)
    ver_p.add_argument("--expected-msg", required=True)
    ver_p.add_argument("--expected-seq", required=True, type=int)
    ver_p.add_argument("--hex", required=True)

    args = parser.parse_args(argv)
    spec = load_icd(args.icd)

    if args.cmd == "generate":
        generate_all(spec, args.cpp_out, args.doc_out, args.lua_out)
        return 0

    if args.cmd == "golden-vectors":
        vectors = build_golden_vectors(spec)
        if args.tsv:
            for v in vectors:
                sys.stdout.write(f"{v['msg_name']}\t{v['seq_num']}\t{v['hex']}\n")
        else:
            json.dump(vectors, sys.stdout, indent=2)
            sys.stdout.write("\n")
        return 0

    if args.cmd == "verify-hex":
        codec = ReferenceCodec(spec)
        decoded = codec.decode_frame(bytes.fromhex(args.hex))
        if decoded["msg_name"] != args.expected_msg:
            sys.stderr.write(
                f"Message mismatch: got {decoded['msg_name']}, expected {args.expected_msg}\n"
            )
            return 1
        if decoded["seq_num"] != args.expected_seq:
            sys.stderr.write(
                f"Seq mismatch: got {decoded['seq_num']}, expected {args.expected_seq}\n"
            )
            return 1
        json.dump(decoded, sys.stdout)
        sys.stdout.write("\n")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
