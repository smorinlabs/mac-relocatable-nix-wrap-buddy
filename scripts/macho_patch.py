#!/usr/bin/env python3
"""Mach-O binary patcher for Experiment 4 (mac-relocatable-nix-wrap-buddy):
1. strip-dylinker: remove LC_LOAD_DYLINKER (Mach-O analog of ELF PT_INTERP -> PT_NULL)
2. hijack-lc-main: redirect LC_MAIN.entryoff to an injected ARM64 trampoline in __TEXT padding
3. inject-dyld-env: append LC_DYLD_ENVIRONMENT (0x27) into free Mach-O header padding
"""

import argparse
import stat
import struct
import subprocess
import sys
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLINKER = 0x0E
LC_DYLD_ENVIRONMENT = 0x27
LC_MAIN = 0x80000028


def parse_macho64(data: bytearray) -> dict:
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        raise ValueError(f"Not a 64-bit Mach-O file (magic=0x{magic:08x})")
    cmds = []
    off = 32
    first_sec_off = 1 << 30
    text_sec = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        cmds.append((off, cmd, cmdsize))
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            soff = off + 72
            for _ in range(nsects):
                secname = data[soff : soff + 16].rstrip(b"\x00").decode(errors="replace")
                segname = data[soff + 16 : soff + 32].rstrip(b"\x00").decode(errors="replace")
                sec_addr, sec_size, sec_off = struct.unpack_from("<QQI", data, soff + 32)
                if sec_off > 0 and sec_off < first_sec_off:
                    first_sec_off = sec_off
                if segname == "__TEXT" and secname == "__text":
                    text_sec = (sec_addr, sec_size, sec_off)
                soff += 80
        off += cmdsize
    return {
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "cmds": cmds,
        "first_sec_off": first_sec_off,
        "free_header_pad": first_sec_off - (32 + sizeofcmds),
        "text_sec": text_sec,
    }


def resign(path: Path) -> None:
    subprocess.run(["codesign", "--force", "--sign", "-", str(path)], check=True, capture_output=True)


def make_writable(path: Path) -> int:
    orig_mode = path.stat().st_mode
    if not (orig_mode & stat.S_IWUSR):
        path.chmod(orig_mode | stat.S_IWUSR)
    return orig_mode


def cmd_strip_dylinker(path: Path) -> None:
    data = bytearray(path.read_bytes())
    info = parse_macho64(data)
    target = None
    for off, cmd, cmdsize in info["cmds"]:
        if cmd == LC_LOAD_DYLINKER:
            target = (off, cmdsize)
            break
    if target is None:
        raise RuntimeError("No LC_LOAD_DYLINKER found")
    off, cmdsize = target
    cmds_end = 32 + info["sizeofcmds"]
    # Shift subsequent load commands left and zero-fill the freed tail
    data[off : cmds_end - cmdsize] = data[off + cmdsize : cmds_end]
    data[cmds_end - cmdsize : cmds_end] = b"\x00" * cmdsize
    struct.pack_into("<II", data, 16, info["ncmds"] - 1, info["sizeofcmds"] - cmdsize)
    mode = make_writable(path)
    try:
        path.write_bytes(data)
        resign(path)
    finally:
        path.chmod(mode)
    print(f"[strip-dylinker] removed LC_LOAD_DYLINKER ({cmdsize} bytes) from {path.name}")


def cmd_hijack_lc_main(path: Path) -> None:
    """Redirect LC_MAIN.entryoff to a 2-instruction ARM64 trampoline in __TEXT padding:
    NOP (or harmless marker) + B <orig_entryoff>, proving LC_MAIN can be redirected
    without runtime __TEXT self-modification.
    """
    data = bytearray(path.read_bytes())
    info = parse_macho64(data)
    lc_main_off = None
    for off, cmd, cmdsize in info["cmds"]:
        if cmd == LC_MAIN:
            lc_main_off = off
            break
    if lc_main_off is None:
        raise RuntimeError("No LC_MAIN found")
    orig_entryoff = struct.unpack_from("<Q", data, lc_main_off + 8)[0]

    # Locate an aligned zero-filled cave in __TEXT just before __text (or just after __text)
    if not info["text_sec"]:
        raise RuntimeError("No __TEXT,__text section found")
    _, text_size, text_off = info["text_sec"]
    # Search for >= 16 bytes of zero padding right before __text inside __TEXT
    # (note: file offset 0..text_off is mapped RX in __TEXT segment on arm64 Mach-O)
    cave_off = (32 + info["sizeofcmds"] + 15) & ~15
    if cave_off + 16 > text_off:
        raise RuntimeError("Not enough padding before __text for ARM64 trampoline")
    if any(b != 0 for b in data[cave_off : cave_off + 16]):
        raise RuntimeError(f"Padding at 0x{cave_off:x} is not zeroed")

    # Assemble 3 ARM64 instructions at cave_off:
    #   +0: nop                      (0xD503201F)
    #   +4: nop                      (0xD503201F)
    #   +8: b (orig_entryoff - (cave_off + 8))
    delta_bytes = orig_entryoff - (cave_off + 8)
    if delta_bytes % 4 != 0:
        raise RuntimeError("Unaligned target entryoff")
    imm26 = (delta_bytes // 4) & 0x03FFFFFF
    b_insn = 0x14000000 | imm26
    struct.pack_into("<III", data, cave_off, 0xD503201F, 0xD503201F, b_insn)
    struct.pack_into("<Q", data, lc_main_off + 8, cave_off)

    mode = make_writable(path)
    try:
        path.write_bytes(data)
        resign(path)
    finally:
        path.chmod(mode)
    print(
        f"[hijack-lc-main] redirected LC_MAIN entryoff 0x{orig_entryoff:x} -> "
        f"trampoline 0x{cave_off:x} (B +0x{delta_bytes:x}) in {path.name}"
    )


def cmd_inject_dyld_env(path: Path, env_str: str) -> None:
    data = bytearray(path.read_bytes())
    info = parse_macho64(data)
    raw = env_str.encode("utf-8") + b"\x00"
    cmdsize = (12 + len(raw) + 7) & ~7  # 8-byte aligned for 64-bit Mach-O
    if cmdsize > info["free_header_pad"]:
        raise RuntimeError(
            f"Not enough free header pad in {path.name}: need {cmdsize}, have {info['free_header_pad']}"
        )
    insert_off = 32 + info["sizeofcmds"]
    if any(b != 0 for b in data[insert_off : insert_off + cmdsize]):
        raise RuntimeError(f"Header pad at 0x{insert_off:x} in {path.name} is not zero-filled")

    payload = bytearray(cmdsize)
    struct.pack_into("<III", payload, 0, LC_DYLD_ENVIRONMENT, cmdsize, 12)
    payload[12 : 12 + len(raw)] = raw
    data[insert_off : insert_off + cmdsize] = payload
    struct.pack_into("<II", data, 16, info["ncmds"] + 1, info["sizeofcmds"] + cmdsize)

    mode = make_writable(path)
    try:
        path.write_bytes(data)
        resign(path)
    finally:
        path.chmod(mode)
    print(
        f"[inject-dyld-env] appended LC_DYLD_ENVIRONMENT ({cmdsize}B, pad_left={info['free_header_pad']-cmdsize}B) "
        f"'{env_str}' -> {path.name}"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("strip-dylinker")
    p1.add_argument("binary", type=Path)

    p2 = sub.add_parser("hijack-lc-main")
    p2.add_argument("binary", type=Path)

    p3 = sub.add_parser("inject-dyld-env")
    p3.add_argument("binary", type=Path)
    p3.add_argument("--env", required=True, help="e.g. DYLD_LIBRARY_PATH=@loader_path/../../.reloc-libs")

    args = ap.parse_args()
    if args.cmd == "strip-dylinker":
        cmd_strip_dylinker(args.binary)
    elif args.cmd == "hijack-lc-main":
        cmd_hijack_lc_main(args.binary)
    elif args.cmd == "inject-dyld-env":
        cmd_inject_dyld_env(args.binary, args.env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
