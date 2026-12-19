# bleak - ELF Binary Analysis and Patching Tool

```
██╗     ██╗     ███████╗ █████╗ ██╗  ██╗
██║     ██║     ██╔════╝██╔══██╗██║ ██╔╝
██████╗ ██║     █████╗  ███████║█████╔╝
██╔══██╗██║     ██╔══╝  ██╔══██║██╔═██╗
██████╔╝███████╗███████╗██║  ██║██║  ██╗
╚═════╝ ╚══════╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝
   ELF Binary Analysis & Patching Tool
```

bleak is a focused command-line tool for static analysis and patching of ELF binaries. It provides manual ELF parsing, Capstone-powered disassembly, cross-reference scanning, ROP gadget discovery, and patching utilities via an interactive REPL or single-command invocation.

---

## Table of Contents

- Quick Start
- Features
- Installation and Build
- Usage
- Command Reference
- Decompilation
- Cache
- Examples and Workflows
- Architecture and Internals
- Project Structure
- Versioning
- Limitations
- Troubleshooting
- Comparison to Other Tools
- Contributing
- Security Notice
- Author
- License

---

## Quick Start

```bash
# Clone and build (no root needed to build)
git clone https://github.com/akn-cybersec/bleak
cd bleak
make

# Optional: install system-wide so 'bleak' works from anywhere
chmod +x scripts/install.sh
./scripts/install.sh

# Run
bleak ./target_binary            # if installed
./bleak ./target_binary          # from the build directory

# One-shot commands
./bleak ./target_binary info
./bleak ./target_binary disas main
./bleak ./target_binary decompile main
./bleak ./target_binary strings 6
```

Common workflow example:

```
bleak> info
bleak> functions
bleak> disas vuln_func
bleak> xrefs 0x401234
bleak> patch 0x401200 9090
bleak> rop find --ret
```

---

## Features

| Feature | Description |
|---|---|
| ELF parsing | Manual header, section, segment, and symbol table parsing (no libelf dependency) |
| Disassembly | x86 / x86-64 disassembly using the Capstone framework |
| Decompilation | C-like pseudocode for one function using angr's decompiler |
| Cross-reference scanning | Scans `.text` for `call`, `jmp`, `mov`, and other branch instructions whose operand text matches a target address |
| Binary patching | In-memory and on-disk patching with automatic `.bak` backup creation |
| Protection analysis | Detects NX, PIE, stack canary (symbol-based), and RELRO (none/full) |
| String extraction | Extracts printable strings from `.rodata` and `.data` |
| Interactive REPL | Persistent command history stored in `.bleak_history` |
| ROP gadget finder | Scans executable sections for gadgets (e.g. `ret`, `syscall`) with filtering options and Python exploit export |
| Hexdump | Hex and ASCII dump of any section with optional offset and length |
| Section/segment listing | Lists ELF sections and program headers with flags and permissions |
| Version info | `bleak --version` reports the release version, git commit, and build timestamp |

---

## Installation and Build

### Dependencies

- Linux x86-64
- GCC or Clang with C++17 support
- Capstone disassembly framework
- GNU Make

### Install Capstone

**Arch Linux:**
```bash
sudo pacman -S capstone
```

**Ubuntu / Debian:**
```bash
sudo apt-get install libcapstone-dev
```

**From source:**
```bash
git clone https://github.com/capstone-engine/capstone
cd capstone && ./make.sh && sudo make install
```

### Build bleak

```bash
# Optimized release build (no root required)
make

# Debug build
make debug

# First-time setup; see Updating below for upgrades
chmod +x scripts/install.sh
./scripts/install.sh

# Clean build artifacts
make clean

# List available Makefile targets
make help
```

Note: `make debug` sets `-g -O0 -DDEBUG` in addition to the release flags. To enable sanitizers, add `-fsanitize=address,undefined` to `DEBUG_FLAGS` in the Makefile.

The resulting binary is `./bleak` in the project root. Object files are placed under `build/`. You can run `./bleak` directly from the root, or use `./scripts/install.sh` to make the installer executable and run the project install script, which copies it to `/usr/bin`.

If you have previously installed bleak to a different prefix, remove the old binary first to avoid one copy silently shadowing the other on your `PATH`:

```bash
which -a bleak
sudo rm /path/to/old/bleak
```

---

## Updating

Pull the latest changes, then run the updater:

```bash
git pull
```

```bash
./scripts/update.sh
```

The updater builds the new version in the repository first. If the build fails, the installed bleak is not changed. After a successful build, it replaces `/usr/bin/bleak` atomically and leaves the Python backend in `/usr/lib/bleak` alone. It runs `install.sh` only when the Python backend is missing.

If bleak is not installed, `update.sh` runs `install.sh`. If `/usr/bin/bleak` exists but is not a bleak build, the updater refuses and changes nothing.

To uninstall bleak:

```bash
./scripts/uninstall.sh
```

The uninstaller removes the installed bleak files only when `/usr/bin/bleak` is a bleak build; it refuses to remove a foreign executable.

---

## Usage

bleak supports two operating modes: interactive REPL and single-command (non-interactive) mode.

### Interactive Mode

Start the REPL by supplying a target binary:

```bash
./bleak ./target_binary
```

The REPL records commands to `.bleak_history` in the current working directory. The in-session `history` command displays the recent session commands by index; timestamps are stored in the on-disk history file.

Signal handling: `Ctrl+C` does not exit the REPL; use `exit`, `quit`, `Ctrl+D`, or an empty line to leave.

### Command-Line Mode

Run a single command non-interactively for scripting and automation:

```bash
./bleak ./binary info
./bleak ./binary functions
./bleak ./binary disas main
./bleak ./binary strings 6
```

Note: `hexdump`, `sections`, and `segments` are currently available only in interactive mode.

---

## Command Reference

This project includes commands such as `info`, `functions`, `disas`, `xrefs`, `patch`, `strings`, `hexdump`, `sections`, `segments`, `rop`, and `version`. See the in-REPL `help` for full usage and examples.

Key commands:

- `info`: Display ELF metadata (entry point, architecture, endianness, sections, protections).
- `functions`: List function symbols with addresses and sizes.
- `disas <name|address>`: Disassemble a named function or an address (targets `.text`).
- `decompile <name|address>`: Generate C-like pseudocode for a named function or address.
- `xrefs <address>`: Textual operand match search in `.text` for references to the given address (hex).
- `patch <address> <hex_bytes>`: Overwrite bytes at a virtual address; creates a `.bak` backup before the first write.
- `strings [min_len]`: Extract printable strings from `.rodata` and `.data` (default minimum length: 4).
- `rop find [--ret] [--syscall]`: Search executable sections for ROP gadgets matching the given filters.
- `version`: Print the current version and build info (same as `bleak --version`).

Warning: patches are written to disk immediately. The `.bak` file is created before the first write and should be kept until the patched binary has been validated.

---

## Decompilation

Decompilation generates C-like pseudocode for one function using angr's decompiler. The output is an approximation for analysis and is not compilable source code.

```bash
./bleak ~/binja-baseline/inputs/test_unstripped decompile main
```

Decompilation requires Python 3 and the backend installed by `scripts/install.sh`. For development, set `BLEAK_PYTHON` to the Python interpreter and `BLEAK_DECOMPILE_SCRIPT` to the decompiler script. The first run is slower because angr analyzes the function. Stripped binaries generally require an address instead of a function name, and output varies with the compiler and optimization level.

## Cache

Results are stored in `.bleak/<sha256>/` in the current working directory. The cache contains `.bleak_history`, disas entries, and decompile entries. It is keyed by the binary contents (SHA-256), so renaming or copying the binary reuses the cache. Cache entries are invalidated when the tool or decompiler version changes.

To clear the cache, run this in the directory containing it:

```bash
rm -rf .bleak/
```

---

## Examples and Workflows

1. Reconnaissance and analysis:

```bash
./bleak ./challenge
bleak> info
bleak> sections
bleak> segments
bleak> functions
bleak> strings 5
bleak> rop find --ret
```

2. Identify a vulnerable function and trace callers:

```
bleak> functions
bleak> disas vuln
bleak> xrefs 0x4011a4
```

---

## Architecture and Internals

bleak consists of five primary modules: `main` (CLI and REPL), `elf_parser` (manual ELF parsing), `disassembler` (Capstone wrapper and xref scanning), `patcher` (file writes and backups), and `rop_finder` (gadget scanning, filtering, and chain/export helpers). ELF structures are read directly from the memory-mapped file; disassembly uses the Capstone C API. Patching performs virtual-to-file offset translation by walking `PT_LOAD` segments and writes bytes via standard stream I/O.

---

## Project Structure

```
bleak/
├── src/          (C++ sources and headers)
│   └── third_party/ (bundled third-party headers)
├── scripts/      (common.sh, install.sh, uninstall.sh, update.sh)
├── tests/        (test.c)
├── python/       (decompile backend and requirements)
├── build/        (compiled object files)
├── Makefile
├── VERSION
├── README.md
├── LICENSE
└── .gitignore
```

---

## Versioning

The project follows a simple `MAJOR.MINOR` scheme recorded in the `VERSION` file at the repository root, bumped manually with each release. The Makefile stamps this version, along with the current git commit hash and UTC build timestamp, directly into the compiled binary.

Check the current version:

```bash
bleak --version
# or
bleak -v
```

Example output:

```
bleak 1.2 (4df5d3a-2026-08-13T10:12:00Z)
```

To release a new version, update `VERSION` and commit it alongside your other changes:

```bash
echo "1.2" > VERSION
git add VERSION
git commit -m "Bump version to 1.2"
```

---

## Limitations

- ELF only: no PE (Windows) or Mach-O (macOS) support
- x86 / x86-64 only: section logic is implemented for these architectures
- Limited 32-bit testing
- RELRO detection: reports `none` or `full` (no partial-RELRO distinction)
- Stack canary detection is symbol-based and may false-negative on stripped binaries
- `xrefs` is a textual operand match rather than a relocation-aware analysis
- `disas` targets `.text` only
- Some dynamic-section helpers are stubs and not exposed via CLI
- No DWARF parsing or dynamic (runtime) analysis

---

## Troubleshooting

Common issues and remedies:

- `Cannot resolve address 0x...`: Verify the address with `segments`; ensure the address falls within a `PT_LOAD` segment and that PIE/ASLR considerations are addressed.
- Missing Capstone: run `ldd ./bleak` and ensure `libcapstone.so` resolves, or install `libcapstone-dev`.
- Permission denied when patching: ensure the target file is writable (`chmod u+w ./target`).
- `.bleak_history` not updating: run bleak from a writable directory.
- Colors or version info look wrong after an update: run `which -a bleak` to check for a stale binary shadowing the current one, then see Updating above.

---

## Comparison to Other Tools

bleak is a lightweight CLI utility intended for quick static analysis and patching workflows (for example, CTFs or exploit development). It is not a replacement for full-featured reverse engineering platforms such as Ghidra, Binary Ninja, or radare2.

---

## Contributing

Contributions are welcome. Before submitting a PR, run `make` and `make debug`, test against representative ELF binaries, and keep changes focused and consistent with the existing C++17 code style.

Planned or suitable first issues include partial-RELRO detection, GOT/PLT table support, exposing interactive-only commands for non-interactive mode, expanding 32-bit coverage, and adding JSON output.

---

## Security Notice

Do not use bleak to analyze or modify binaries without authorization. The tool is intended for security research, CTFs, and authorized reverse engineering work. The authors are not responsible for misuse.

---

## Author

> "Trust The Process" - My Princess

> kaizen_dragon

---

## License

MIT License

```
Copyright (c) 2026 kaizen_dragon

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
```
