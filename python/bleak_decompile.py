#!/usr/bin/env python3
"""Decompile one function from an ELF binary with angr."""

import argparse
import json
import logging
import sys


def emit(value, exit_code):
    print(json.dumps(value, ensure_ascii=False))
    return exit_code


def parse_args():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--function", required=True)
    try:
        return parser.parse_args()
    except SystemExit as error:
        raise ValueError("usage requires --binary <path> and --function <name or 0xADDRESS>") from error


def resolve_function(project, requested):
    if requested.lower().startswith("0x"):
        try:
            address = int(requested, 16)
        except ValueError as error:
            raise ValueError(f"invalid function address: {requested}") from error
        function = project.kb.functions.get(address)
        if function is None:
            # bleak reports PIE symbol values, while angr indexes rebased
            # addresses. Try the main object's load base as a fallback.
            function = project.kb.functions.get(
                project.loader.main_object.mapped_base + address
            )
        if function is None:
            raise ValueError(f"function not found at {requested}")
        return function

    symbol = project.loader.find_symbol(requested)
    if symbol is None:
        raise ValueError(f"function not found in symbol table: {requested}")

    matches = list(project.kb.functions.get_by_name(requested))
    if not matches:
        function = project.kb.functions.get(symbol.rebased_addr)
        if function is not None:
            return function
    if not matches:
        raise ValueError(f"function not found: {requested}")
    return matches[0]


def canonical_address(project, function):
    if project.loader.main_object.pic:
        return function.addr - project.loader.main_object.mapped_base
    return function.addr


def main():
    try:
        args = parse_args()

        # angr may emit a missing-unicorn support message while importing. Keep
        # that diagnostic off normal output; the result contract is stdout JSON.
        logging.getLogger("angr.state_plugins.unicorn_engine").setLevel(logging.CRITICAL)
        import angr

        project = angr.Project(args.binary, auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True)
        function = resolve_function(project, args.function)
        decompiler = project.analyses.Decompiler(function, cfg=cfg)
        output = decompiler.codegen.text
        if output is None:
            raise ValueError(f"decompiler produced no output for {function.name}")

        return emit(
            {
                "address": f"0x{canonical_address(project, function):x}",
                "function": function.name,
                "output": output,
                "decompiler_version": angr.__version__,
            },
            0,
        )
    except Exception as error:
        return emit({"error": str(error)}, 1)


if __name__ == "__main__":
    sys.exit(main())
