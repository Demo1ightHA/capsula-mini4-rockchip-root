#!/usr/bin/env python3
"""Offline Mini-4 preparation and Windows PnP inspection."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import zlib


EXE_SHA = "b2f775738cf1dc698053bf9045ab062e12e7eef9c48e16da5b16afc4e97b93b0"
BOOT_SHA = "d44fafc8ce45c95857c56381b7c0a22f2211fa375f32010915e8f1d3df3a50de"
PREPARED_SHA = "082e4fe4fded7609dbb1195a4c7311e9ea41f6d8d2b90244d9857fab47b0f452"
BOOT_OFFSET = 0x237F18
BOOT_SIZE = 285063
SECTOR = 512


def digest(path):
    checksum = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def read_at(stream, offset, size):
    if offset < 0:
        raise ValueError("Invalid negative file offset")
    stream.seek(offset)
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("File is truncated")
    return data


def inspect_gpt(path):
    """Read primary GPT from a full disk or a header-first .gpt.bin."""
    with Path(path).open("rb") as stream:
        prefix = stream.read(8)
        file_header_offset = 0 if prefix == b"EFI PART" else SECTOR
        header = read_at(stream, file_header_offset, SECTOR)
        if header[:8] != b"EFI PART":
            raise ValueError("Primary GPT signature missing")
        revision, size, stored_crc, reserved = struct.unpack_from("<4I", header, 8)
        if revision != 0x10000 or not 92 <= size <= SECTOR or reserved:
            raise ValueError("Unsupported or malformed GPT header")
        copy = bytearray(header[:size])
        copy[16:20] = bytes(4)
        if zlib.crc32(copy) != stored_crc:
            raise ValueError("GPT header CRC mismatch")
        current, alternate, first_usable, last_usable = struct.unpack_from("<4Q", header, 24)
        entry_lba, count, entry_size, entries_crc = struct.unpack_from("<Q3I", header, 72)
        if current != 1 or alternate <= last_usable or first_usable > last_usable:
            raise ValueError("Invalid primary GPT bounds")
        if entry_lba < 2 or not 1 <= count <= 16384:
            raise ValueError("Invalid GPT entry array")
        if entry_size < 128 or entry_size % 128 or count * entry_size > 16 * 1024 * 1024:
            raise ValueError("Unsupported GPT entry size")
        entries_end_lba = entry_lba + (count * entry_size + SECTOR - 1) // SECTOR
        if entries_end_lba > first_usable:
            raise ValueError("GPT entries overlap usable storage")
        file_start_lba = 1 if file_header_offset == 0 else 0
        entries = read_at(stream, (entry_lba - file_start_lba) * SECTOR, count * entry_size)
    if zlib.crc32(entries) != entries_crc:
        raise ValueError("GPT entry CRC mismatch")
    partitions = []
    for offset in range(0, len(entries), entry_size):
        entry = entries[offset:offset + entry_size]
        if entry[:16] == bytes(16):
            continue
        start, end = struct.unpack_from("<QQ", entry, 32)
        if not first_usable <= start <= end <= last_usable:
            raise ValueError("Partition outside usable GPT bounds")
        name = entry[56:128].decode("utf-16-le").split("\0", 1)[0]
        partitions.append({
            "name": name, "first_lba": start, "last_lba": end,
            "bytes": (end - start + 1) * SECTOR,
        })
    ordered = sorted(partitions, key=lambda p: p["first_lba"])
    for previous, current_partition in zip(ordered, ordered[1:]):
        if previous["last_lba"] >= current_partition["first_lba"]:
            raise ValueError("Partitions overlap")
    return {"primary_header_crc": "ok", "primary_entries_crc": "ok", "partitions": partitions}


def inspect_userdata(path):
    path = Path(path)
    with path.open("rb") as stream:
        sb = read_at(stream, 1024, 1024)
    if struct.unpack_from("<H", sb, 56)[0] != 0xEF53:
        raise ValueError("Ext filesystem signature missing")
    blocks = struct.unpack_from("<I", sb, 4)[0]
    log_block_size = struct.unpack_from("<I", sb, 24)[0]
    if log_block_size > 6 or not blocks:
        raise ValueError("Invalid ext block geometry")
    incompat = struct.unpack_from("<I", sb, 96)[0]
    if incompat & 0x80:
        raise ValueError("64-bit ext block counts are unsupported")
    block_size = 1024 << log_block_size
    fs_bytes = blocks * block_size
    if fs_bytes > path.stat().st_size:
        raise ValueError("Filesystem exceeds image length")
    compatible = struct.unpack_from("<I", sb, 92)[0]
    return {
        "format": "ext-family", "block_size": block_size, "blocks": blocks,
        "filesystem_bytes": fs_bytes, "image_bytes": path.stat().st_size,
        "has_journal": bool(compatible & 4), "sha256": digest(path),
        "full_fsck": "Run e2fsck -fn separately",
    }


def prepare_loader(exe, boot, output):
    exe, boot, output = Path(exe), Path(boot), Path(output)
    if digest(exe) != EXE_SHA:
        raise ValueError("Expected the pinned capsula-jb v0.1.5 Windows x86_64 executable")
    if boot.stat().st_size != BOOT_SIZE or digest(boot) != BOOT_SHA:
        raise ValueError("Expected the pinned official Mini-4 BOOT blob")
    original = exe.read_bytes()
    if len(original) < BOOT_OFFSET + BOOT_SIZE:
        raise ValueError("Executable is truncated")
    prepared = original[:BOOT_OFFSET] + boot.read_bytes() + original[BOOT_OFFSET + BOOT_SIZE:]
    if hashlib.sha256(prepared).hexdigest() != PREPARED_SHA:
        raise ValueError("Prepared executable checksum mismatch")
    # Exclusive creation preserves every existing file, including the input EXE.
    with output.open("xb") as stream:
        try:
            stream.write(prepared)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            output.unlink()
            raise
    return {"prepared_sha256": digest(output), "bytes": len(prepared), "command": "--wait 30 backup"}


def doctor():
    if sys.platform != "win32":
        raise ValueError("PnP inspection requires Windows")
    script = r"""
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()
    $ErrorActionPreference = 'Stop'
    $rows = @(Get-PnpDevice -PresentOnly |
      Where-Object {
        $_.InstanceId.StartsWith('USB\VID_2207&PID_330D\') -or
        $_.InstanceId.StartsWith('USB\VID_2207&PID_330E\') -or
        $_.InstanceId.StartsWith('USB\VID_2207&PID_0006\')
      } |
      ForEach-Object {
        $code = Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_ProblemCode
        [pscustomobject]@{
          usb_id = [regex]::Match($_.InstanceId, 'VID_2207&PID_[0-9A-F]{4}').Value
          status = [string]$_.Status
          problem_code = [int]$code.Data
        }
      })
    ConvertTo-Json -InputObject $rows -Compress
    """
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, timeout=30, check=False,
    )
    if result.returncode:
        raise ValueError("PnP query failed. Inspect the target device in Device Manager.")
    devices = json.loads(result.stdout.decode("utf-8-sig"))
    return {"devices": devices, "found": bool(devices)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("doctor", help="Read Rockchip PnP state on Windows")
    for name in ("sha256", "inspect-gpt", "inspect-userdata"):
        commands.add_parser(name).add_argument("file", type=Path)
    prepare = commands.add_parser("prepare-loader", help="Create a verified host EXE copy")
    prepare.add_argument("--exe", required=True, type=Path)
    prepare.add_argument("--boot", required=True, type=Path)
    prepare.add_argument("--out", required=True, type=Path)
    build = commands.add_parser("build-adbd", help="Build pinned USB-only RSA adbd on the PC")
    build.add_argument("--public-key", required=True, type=Path)
    build.add_argument("--zig", required=True, type=Path)
    build.add_argument("--out", required=True, type=Path)
    build.add_argument("--archive", type=Path, help="Optional verified offline adbd source archive")
    build.add_argument("--mincrypt", type=Path, help="Optional verified offline AOSP source directory")
    test = commands.add_parser("test-adbd", help="Run ARM64 authentication regression on the PC")
    test.add_argument("--binary", required=True, type=Path)
    test.add_argument("--public-key", required=True, type=Path)
    image = commands.add_parser("prepare-userdata", help="Prepare a new image file; never flash")
    for arg in ("original", "binary", "public-key", "system-a", "system-b", "e2fs-dir", "out"):
        image.add_argument("--" + arg, required=True, type=Path)
    extract = commands.add_parser("extract-stock", help="Read and verify stock system files using 7-Zip")
    for arg in ("image", "sevenzip", "out"):
        extract.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command in ("build-adbd", "test-adbd", "extract-stock", "prepare-userdata") and not __debug__:
            raise ValueError("Run the builder without Python -O")
        if args.command == "doctor":
            result = doctor()
        elif args.command == "sha256":
            result = {"sha256": digest(args.file)}
        elif args.command == "inspect-gpt":
            result = inspect_gpt(args.file)
        elif args.command == "inspect-userdata":
            result = inspect_userdata(args.file)
        elif args.command == "prepare-loader":
            result = prepare_loader(args.exe, args.boot, args.out)
        elif args.command == "build-adbd":
            from builder.build import build_adbd
            result = build_adbd(args.public_key, args.zig, args.out, args.archive, args.mincrypt)
        elif args.command == "test-adbd":
            from builder.auth_test import test_adbd
            result = test_adbd(args.binary, args.public_key)
        elif args.command == "extract-stock":
            from builder.image import extract_stock
            result = extract_stock(args.image, args.sevenzip, args.out)
        else:
            from builder.image import prepare_userdata
            result = prepare_userdata(args.original, args.binary, args.public_key,
                                      [args.system_a, args.system_b], args.e2fs_dir, args.out)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    except ImportError:
        print("Error: install builder/requirements.txt; see docs/BUILD.md", file=sys.stderr)
        return 1
    except (OSError, ValueError, AssertionError, KeyError, struct.error, subprocess.SubprocessError) as error:
        # OS exceptions may include private local paths, so keep public output bounded.
        message = str(error) if isinstance(error, ValueError) else type(error).__name__
        print("Error: " + message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
